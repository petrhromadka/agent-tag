// agent-tag dashboard: the activity timeline of one launch (#/agent/<launch id>).
// Plain JavaScript, no dependencies, nothing loaded from another origin. All text reaches the
// page through textContent, never as markup.
//
// One vertical timeline joins what the logs on this machine say about a launch: the launch and its
// refusal, the verdicts of watch, the tool calls of the agent's hooks (grouped and collapsible), the
// MCP servers and skills it was configured with and what drifted, the gateway requests per minute, the
// processes it started and the enforcement actions. Every source that has nothing for this launch is
// said so, with the command that turns it on, instead of leaving a gap.
//
// The list is windowed: only the rows in view (and a few more) are in the page, each row has the same
// height, so ten thousand events cost what thirty do. It is a tree for the keyboard and for screen
// readers (aria-activedescendant, levels, positions); selecting a row shows its details beside the list.
'use strict';

(() => {
  const AT = window.AT;
  const M = AT.timelineModel;
  const { h, icon, tone, copyButton, plural, shortId, route, root, emptyState } = AT;
  const SVGNS = 'http://www.w3.org/2000/svg';
  const KIND = Object.fromEntries(M.KINDS.map((k) => [k.key, k]));
  // Rows show the time of day without AM or PM, which would not fit a phone; the details have the whole date and time.
  const timeFmt = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
  const minuteFmt = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', hour12: false });

  async function load() {
    const id = route().arg;
    try {
      return { id, tl: await AT.api('/api/timeline?launch=' + encodeURIComponent(id)) };
    } catch (e) {
      if (e.status === 404 || e.status === 400) return { id, missing: e.message };
      throw e;
    }
  }

  function clockOf(ev) {
    const t = new Date(ev.t);
    return isNaN(t) ? '' : timeFmt.format(t);
  }

  function zoneOf(ev) {
    const t = new Date(ev.t);
    return isNaN(t) ? null : window.ATTime.full(t);
  }

  function num(n) { return n.toLocaleString(); }

  function svg(tag, attrs, ...kids) {
    const el = document.createElementNS(SVGNS, tag);
    for (const [k, v] of Object.entries(attrs || {})) if (v != null && v !== false) el.setAttribute(k, v);
    for (const kid of kids) if (kid) el.append(kid);
    return el;
  }

  // ---------- what a row says ----------

  function toolWords(ev) {
    if (ev.mcp_server) return ev.mcp_server + (ev.mcp_tool ? ' / ' + ev.mcp_tool : '');
    return ev.tool || 'tool';
  }

  // reasonDetail is a reason for a detail panel: its words, then the code in a <code>.
  function reasonDetail(code) {
    return code ? [h('strong', { text: AT.reasonTitle(code) }), ' ', AT.reasonCode(code)] : '';
  }

  function gatewaySummary(ev) {
    const parts = [];
    if (ev.forwarded) parts.push(ev.forwarded + ' forwarded');
    if (ev.rejected) parts.push(ev.rejected + ' refused');
    if (ev.errors) parts.push(plural(ev.errors, 'error'));
    if (ev.would_deny) parts.push(ev.would_deny + ' would be refused');
    const why = Object.entries(ev.reasons || {}).sort((a, b) => b[1] - a[1]).slice(0, 2).map((r) => AT.reasonTitle(r[0]));
    return parts.join(', ') + (why.length ? ': ' + why.join(', ') : '');
  }

  // rowText: the title and the summary of a row.
  function rowText(row) {
    if (row.type === 'group') {
      const s = row.sum;
      const top = s.tools.slice(0, 4).map((t) => t[0] + ' ×' + t[1]).join(', ') + (s.tools.length > 4 ? ', …' : '');
      return [plural(s.count, 'tool call'), top];
    }
    const ev = row.ev;
    switch (ev.kind) {
      case 'tool': {
        // The log keeps only the program of a command ("git"); the request of a gated call has the whole call.
        const call = ev.approval && ev.approval.call ? ev.approval.call.replace(new RegExp('^' + (ev.tool || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + ': '), '') : '';
        return [toolWords(ev), call || (ev.summary && ev.summary !== toolWords(ev) ? ev.summary : '')];
      }
      case 'gateway': return [ev.title, gatewaySummary(ev)];
      case 'process': return [ev.title, ev.summary + (ev.pid ? ' (pid ' + ev.pid + ')' : '')];
      default: return [ev.title, ev.summary || ''];
    }
  }

  // rowTone: the tone of a row, a group takes the worst of its calls.
  function rowTone(row) {
    if (row.type === 'group') return row.sum.denied ? 'bad' : row.sum.held || row.sum.failed || row.sum.flagged ? 'warn' : '';
    return row.ev.tone || '';
  }

  // The states of a call that a require_approval rule matched (the states of the Approvals page): what a row says,
  // and the sentence of the details. "Denied" is not among them: only a deny rule denies.
  const APPROVAL_STATE = {
    waiting: { tone: 'warn', label: 'Waiting for a person', short: 'Waiting', text: 'The hook refused this call, and refuses it again on every retry until a person approves it.' },
    approved: { tone: 'good', label: 'Approved', short: 'Approved', text: 'A person approved this call. The agent’s retry passes while the approval lasts.' },
    expired: { tone: 'neutral', label: 'Expired', short: 'Expired', text: 'This call was approved, and the approval has ended. The next retry is refused again until a person approves it again.' },
    used: { tone: 'neutral', label: 'Used', short: 'Used', text: 'This call was approved for one use, and the use is spent. The next retry is refused again until a person approves it again.' },
    'would-hold': { tone: 'warn', label: 'Would wait for a person', short: 'Would wait', text: 'The hook policy is in report mode: the call ran. In enforce mode it would be refused until a person approves it.' },
    unlisted: { tone: 'warn', label: 'Held', short: 'Held', text: 'A rule held this call. Its request is no longer in the approvals directory (a request nobody answered leaves it after a day).' },
  };

  // approvalBadge: the word on a row for a gated call, with the end of the approval when there is one.
  function approvalBadge(a) {
    const st = APPROVAL_STATE[a.state] || APPROVAL_STATE.unlisted;
    const until = a.state === 'approved' && a.until ? ' until ' + AT.clock(a.until) : '';
    // On a phone the row has room for one word: the CSS shows the short form there, and the full one on the details.
    const b = tone(st.tone, '', st.text);
    b.setAttribute('data-state', a.state === 'would-hold' || a.state === 'unlisted' ? 'waiting' : a.state);
    b.append(h('span', { class: 'bd-long', text: st.label + until }), h('span', { class: 'bd-short', text: st.short, 'aria-hidden': 'true' }));
    return b;
  }

  // rowBadge: the one word that says what was decided or went wrong, never colour alone.
  function rowBadge(row) {
    if (row.type === 'group') {
      if (row.sum.denied) return tone('bad', row.sum.denied + ' refused');
      if (row.sum.held) return tone('warn', row.sum.held + ' waiting', row.sum.held + ' call' + (row.sum.held === 1 ? '' : 's') + ' in the group wait' + (row.sum.held === 1 ? 's' : '') + ' for a person to approve ' + (row.sum.held === 1 ? 'it' : 'them') + '.');
      if (row.sum.failed) return tone('warn', row.sum.failed + ' failed');
      if (row.sum.flagged) return tone('warn', plural(row.sum.flagged, 'secret'), row.sum.flagged + ' call' + (row.sum.flagged === 1 ? '' : 's') + ' in the group name a path of the sensitive path list (secret access).');
      return null;
    }
    const ev = row.ev;
    switch (ev.kind) {
      case 'tool':
        if (ev.approval) return approvalBadge(ev.approval);
        if (ev.decision === 'denied:scope') return tone('bad', 'Outside scope', 'The tool scope signed in the tag does not allow this call, and the hook refused it.');
        if (ev.decision === 'denied:rule') return tone('bad', 'Denied by rule', 'A deny rule of the hook policy matched, and the hook refused the call.');
        if (ev.decision === 'denied:authzen') return tone('bad', 'Denied by PDP', ev.authzen_reason || 'The AuthZEN policy decision point denied the call, or could not be asked, and the hook refused it.');
        if (ev.decision === 'deny') return tone('bad', 'Denied');
        if (ev.decision === 'ask') return tone('warn', 'Held');
        if (ev.scope === 'would-deny') return tone('warn', 'Would be refused', 'The call is outside the tool scope (or a deny rule matches) and the hook is in report mode, so it ran.');
        if (ev.authzen === 'would-deny') return tone('warn', 'PDP would refuse', ev.authzen_reason || 'The AuthZEN policy decision point denied the call and the hook is in report mode, so it ran.');
        if (ev.status === 'error') return tone('warn', 'Failed');
        if (ev.finding === 'secret-access') return tone('warn', 'Secret access', 'The call names a path of the sensitive path list: ' + (ev.sensitive || []).join(', ') + '. It says what the command line or the tool arguments name, not that the file was read.');
        return null;
      case 'gateway':
        if (ev.rejected) return tone('bad', ev.rejected + ' refused');
        if (ev.errors) return tone('warn', plural(ev.errors, 'error'));
        if (ev.would_deny) return tone('warn', ev.would_deny + ' would be refused');
        return null;
      case 'verdict': {
        if (!ev.verdict) return null;
        const cat = AT.catOf({ verdict: ev.verdict, mine: ev.mine });
        return AT.badge(cat);
      }
      case 'launch': return ev.tone === 'bad' ? tone('bad', ev.reason === 'config' ? 'Refused: config' : 'Refused') : ev.event === 'config-findings' ? tone('warn', 'Config') : ev.tone === 'warn' ? tone('warn', 'Non-zero exit') : null;
      case 'config': return ev.event === 'changed' ? tone('bad', 'Changed') : ev.event === 'new' ? tone('warn', 'New') : ev.event === 'removed' ? tone('neutral', 'Removed') : null;
      case 'enforce': return tone(ev.tone === 'bad' ? 'bad' : 'warn', ev.outcome ? ev.outcome : 'pending');
      default: return null;
    }
  }

  // ---------- the details beside the list ----------

  // The states of the tool scope in a call: what it found and what the hook did about it.
  const AUTHZEN_STATE = { allow: 'Permitted', deny: 'Denied', 'would-deny': 'Denied (report mode, the call ran)', error: 'Could not be asked, or no decision' };
  const SCOPE_STATE = { denied: 'Refused', 'would-deny': 'Would be refused (report mode, the call ran)', 'cannot-tell': 'Part of the command could not be read' };

  function pre(text) { return h('pre', { class: 'tl-pre', text }); }

  // decisionWords: what the hook did with a call that a rule gated. The record's own word for a held call is
  // "deny", which the page does not repeat: that word is for deny rules.
  function decisionWords(ev) {
    const a = ev.approval;
    if (a.gate === 'granted') return 'Allowed: an approval covered the call';
    return ev.decision === 'deny' ? 'Held: refused until a person approves it' : 'Allowed (report mode): a rule would have held it';
  }

  // approvalBlock: the request behind a gated call, joined from the approvals directory: its state, the rule and its
  // message, the call as the approver reads it, and the command that approves it (text; the page never approves).
  function approvalBlock(a) {
    const st = APPROVAL_STATE[a.state] || APPROVAL_STATE.unlisted;
    const end = a.until ? [AT.timeEl(a.until, AT.clock(a.until)), a.once ? ' (one use)' : ''] : null;
    return h('section', { class: 'tl-approval', 'data-state': a.state, 'aria-label': 'Approval' },
      h('h4', { text: 'Approval' }),
      h('p', { class: 'tl-approval-state' }, approvalBadge(a), ' ', st.text),
      AT.kvList([
        ['Request', a.request ? h('a', { class: 'mono', href: '#/approvals?r=' + encodeURIComponent(a.request), text: a.request }) : ''],
        ['Rule', a.rule], ['Rule message', a.message], ['Approved until', end], ['Approver key', a.approved_by, true],
      ]),
      a.call ? [h('h4', { text: 'The call, as the approver reads it' }), pre(a.call)] : null,
      a.state === 'waiting' && a.command ? [h('h4', { text: 'To approve it, in a shell with an approver key' }), AT.cmdBlock(a.command + ' --ttl 10m', 'the approve command')] : null,
      a.request ? h('p', {}, h('a', { class: 'btn', href: '#/approvals?r=' + encodeURIComponent(a.request) }, 'Open in Approvals')) : null);
  }

  function hashLine(label, hash) {
    return hash ? [label, h('span', { class: 'tl-hash' }, h('span', { class: 'val', text: hash }), copyButton(hash, 'the hash'))] : null;
  }

  function breakdown(sum) {
    const max = Math.max(1, ...sum.tools.map((t) => t[1]));
    return h('ul', { class: 'tl-bars' }, sum.tools.slice(0, 12).map((t) => h('li', {},
      h('span', { class: 'tl-bar-name', text: t[0] }),
      h('span', { class: 'tl-bar-track', 'aria-hidden': 'true' }, (() => { const b = h('span', {}); b.style.width = (100 * t[1]) / max + '%'; return b; })()),
      h('span', { class: 'tl-bar-n num', text: t[1] }))));
  }

  function configList(items) {
    if (!items || !items.length) return null;
    const by = {};
    for (const i of items) (by[i.kind] = by[i.kind] || []).push(i);
    const names = { mcp: 'MCP servers', skill: 'Skills', hook: 'Hooks', rules: 'Rules files' };
    return h('div', { class: 'tl-cfg' }, ['mcp', 'skill', 'hook', 'rules'].filter((k) => by[k]).map((k) => h('section', {},
      h('h4', { text: names[k] + ' (' + by[k].length + ')' }),
      h('ul', {}, by[k].map((i) => h('li', {},
        h('strong', { text: i.name }),
        i.disabled ? h('span', { class: 'muted', text: ' (switched off)' }) : null,
        h('span', { class: 'muted small', text: ' ' + [i.scope, i.source].filter(Boolean).join(' · ') }),
        i.old_hash ? h('div', { class: 'tl-hash small' }, h('span', { class: 'muted', text: 'was ' }), h('span', { class: 'val mono', text: i.old_hash })) : null,
        i.hash ? h('div', { class: 'tl-hash small' }, h('span', { class: 'muted', text: i.old_hash ? 'now ' : 'hash ' }), h('span', { class: 'val mono', text: i.hash })) : null,
        i.note ? h('div', { class: 'muted small', text: i.note }) : null))))));
  }

  function detailFor(row, first) {
    if (!row) return h('p', { class: 'muted', text: 'Select an event to see what the log recorded about it.' });
    if (row.type === 'group') {
      const s = row.sum;
      const span = Date.parse(row.last.t) - Date.parse(row.first.t);
      return h('div', { class: 'tl-d' },
        h('h3', { text: plural(s.count, 'tool call') }),
        AT.kvList([
          ['From', AT.timeEl(row.first.t)], ['To', AT.timeEl(row.last.t)], ['Span', M.duration(span)],
          ['Refused', s.denied ? String(s.denied) : ''], ['Failed', s.failed ? String(s.failed) : ''], ['Secret access', s.flagged ? String(s.flagged) : ''],
        ]),
        h('h4', { text: 'Tools' }), breakdown(s),
        h('p', { class: 'muted small', text: 'Press Enter or the arrow keys to open the group and see each call.' }));
    }
    const ev = row.ev;
    const at = new Date(ev.t);
    const pairs = [
      ['When', h('time', { datetime: ev.t, title: isNaN(at) ? null : window.ATTime.full(at), text: isNaN(at) ? ev.t : window.ATTime.local(at) })],
      // An event dated before the launch (a clock that differs, or work the launch did not start) is "before the start".
      ['Since the start', first ? (Date.parse(ev.t) < first ? M.duration(first - Date.parse(ev.t)) + ' before the start' : M.offset(Date.parse(ev.t) - first)) : ''],
    ];
    let extra = null;
    switch (ev.kind) {
      case 'tool':
        pairs.push(['Tool', ev.tool], ['Kind of tool', ev.class], ['MCP server', ev.mcp_server], ['MCP tool', ev.mcp_tool],
          ['Target', ev.summary], ['Decision', ev.approval ? decisionWords(ev) : ev.decision], ['Tool scope', ev.scope ? SCOPE_STATE[ev.scope] || ev.scope : ''], ['Matcher', ev.scope_matcher, true], ['Scope of', ev.scope_by], ['Because', ev.scope_detail], ['Finding', ev.finding === 'secret-access' ? 'Secret access: ' + (ev.sensitive || []).join(', ') : ''], ['Policy decision point', ev.authzen ? AUTHZEN_STATE[ev.authzen] || ev.authzen : ''], ['Its reason', ev.authzen_reason], ['Result', ev.status], ['Exit code', ev.exit_code != null ? String(ev.exit_code) : ''],
          ['Took', ev.ms ? ev.ms + ' ms' : ''], ['Call id', ev.call_id, true], hashLine('Arguments digest', ev.args_sha256),
          ['Arguments size', ev.args_bytes ? ev.args_bytes + ' bytes' : ''], ['Cut', (ev.truncated || []).join(', ')]);
        extra = [
          ev.approval ? approvalBlock(ev.approval) : null,
          ev.args ? [h('h4', { text: 'Arguments, as recorded' }), pre(ev.args)]
            : h('p', { class: 'muted small', text: 'The arguments are not in the log: the hook keeps a digest unless it runs with --record-args.' }),
        ];
        break;
      case 'gateway':
        pairs.push(['Minute', ev.minute ? h('time', { datetime: ev.minute, text: minuteFmt.format(new Date(ev.minute)) }) : ''], ['Requests', String(ev.requests)], ['Forwarded', String(ev.forwarded || 0)], ['Refused', String(ev.rejected || 0)],
          ['Errors', String(ev.errors || 0)], ['Would be refused', ev.would_deny ? String(ev.would_deny) : ''], ['Bytes', AT.bytes(ev.bytes || 0)]);
        if (ev.reasons) extra = [h('h4', { text: 'Reasons' }), h('ul', { class: 'tl-reasons' }, Object.entries(ev.reasons).sort((a, b) => b[1] - a[1]).map((r) => h('li', {}, h('span', { class: 'num', text: r[1] + '×' }), ' ', AT.reasonEl(r[0], 'tl-reason'))))];
        break;
      case 'verdict':
        pairs.push(['Verdict', ev.verdict ? AT.badge(AT.catOf({ verdict: ev.verdict, mine: ev.mine })) : ''], ['Reason', reasonDetail(ev.reason)], ['Tag', ev.tag_id, true], ['Detail', ev.summary]);
        break;
      case 'launch':
        if (ev.reason === 'config') {
          pairs.push(['Event', ev.event], ['Not on an allow-list', ev.summary], ['Gate', ev.detail], ['Tag', ev.tag_id, true]);
          extra = h('p', { class: 'muted small', text: 'Approve what you trust with agent-tag allow, signed with a key this machine trusts; agent-tag inventory lists every artifact.' });
          break;
        }
        pairs.push(['Event', ev.event], ['Reason', reasonDetail(ev.reason)], ['Command', ev.summary, true], ['Launch', ev.detail], ['Tag', ev.tag_id, true]);
        break;
      case 'enforce':
        pairs.push(['Reason', reasonDetail(ev.reason)], ['Action', ev.action], ['Outcome', ev.outcome], ['Process ids', (ev.pids || []).join(', ')], ['Detail', ev.summary]);
        break;
      case 'process':
        pairs.push(['Process id', ev.pid ? String(ev.pid) : ''], ['Name', ev.summary], ['Depth', ev.depth >= 0 ? String(ev.depth + 1) + ' below the agent' : 'the agent itself']);
        break;
      case 'config':
        pairs.push(['What differs', (ev.what || []).join(', ')], ['Note', ev.note], ['Detail', ev.detail]);
        extra = configList(ev.items);
        break;
      default: break;
    }
    return h('div', { class: 'tl-d' },
      h('h3', { text: ev.title }),
      AT.kvList(pairs.filter(Boolean)),
      extra,
      h('div', { class: 'tl-d-actions' }, copyButton(JSON.stringify(ev, null, 2), 'the event as JSON')));
  }

  // ---------- the activity chart ----------

  // drawChart draws the session along one time axis: tool calls and gateway requests per slot (what was refused or
  // failed is hatched and red), and the other events as marks. It adds to the list, never replaces it: it is for the
  // mouse (a press jumps to that time) and carries the same numbers in its label.
  function drawChart(host, data, width, onJump) {
    host.replaceChildren();
    const first = Date.parse(data.first), last = Date.parse(data.last);
    if (!data.first || !(last > first)) { host.hidden = true; return null; }
    host.hidden = false;
    const labelW = width < 480 ? 54 : 78, padR = 8, axisH = 20;
    const plotW = Math.max(120, width - labelW - padR);
    const n = Math.max(12, Math.min(120, Math.floor(plotW / 7)));
    const evs = data.events;
    const bk = M.buckets(evs, data.first, data.last, n);
    const laneH = 34, laneGap = 6;
    const lanes = [{ key: 'tool', label: 'Tools' }, { key: 'gateway', label: 'Gateway' }, { key: 'marks', label: 'Events' }]
      .filter((l) => l.key === 'marks' || data.counts[l.key]);
    const height = lanes.length * (laneH + laneGap) + axisH;
    const slotW = plotW / n;
    const el = svg('svg', { class: 'tl-chart-svg', viewBox: '0 0 ' + width + ' ' + height, width, height, role: 'img' });
    el.append(svg('defs', {}, svg('pattern', { id: 'tl-hatch', width: 5, height: 5, patternUnits: 'userSpaceOnUse', patternTransform: 'rotate(45)' },
      svg('rect', { width: 5, height: 5, class: 'tl-hatch-bg' }), svg('rect', { width: 2, height: 5, class: 'tl-hatch-line' }))));
    const band = svg('rect', { class: 'tl-band', x: labelW, y: 0, width: 0, height: height - axisH });
    el.append(band);
    const slotTime = (i) => first + ((last - first) * i) / n;
    const lanesInfo = [];
    lanes.forEach((lane, li) => {
      const y0 = li * (laneH + laneGap);
      el.append(svg('text', { class: 'tl-lane-label', x: 0, y: y0 + laneH / 2 + 4 }, document.createTextNode(lane.label)));
      el.append(svg('line', { class: 'tl-lane-base', x1: labelW, x2: labelW + plotW, y1: y0 + laneH, y2: y0 + laneH }));
      if (lane.key === 'marks') {
        // lifecycle marks (launch, verdicts, enforcement) on the upper row, configuration and processes on the lower
        const rowY = { launch: y0 + 9, verdict: y0 + 9, enforce: y0 + 9, config: y0 + 25, process: y0 + 25 };
        bk.forEach((b, i) => {
          const seen = new Set();
          for (const ev of b.marks) {
            const key = ev.kind + (ev.tone || '');
            if (seen.has(key)) continue;
            seen.add(key);
            const cx = labelW + (i + 0.5) * slotW + (seen.size - 1) * 7, cy = rowY[ev.kind] || y0 + 20;
            const cls = 'tl-mark tl-mark-' + ev.kind + (ev.tone ? ' tl-tone-' + ev.tone : '');
            const t = svg('title', {}, document.createTextNode(clockOf(ev) + ' ' + window.ATTime.zoneShort(new Date(ev.t)) + ' ' + ev.title));
            let g;
            if (ev.kind === 'launch') g = svg('path', { class: cls, d: 'M' + cx + ' ' + (cy - 5) + 'l5 5-5 5-5-5z' });
            else if (ev.kind === 'enforce') g = svg('rect', { class: cls, x: cx - 4, y: cy - 4, width: 8, height: 8 });
            else if (ev.kind === 'config') g = svg('path', { class: cls, d: 'M' + cx + ' ' + (cy - 5) + 'l5 9h-10z' });
            else g = svg('circle', { class: cls, cx, cy, r: ev.kind === 'process' ? 2.5 : 4.5 });
            g.append(t);
            el.append(g);
          }
        });
        return;
      }
      const maxV = Math.max(1, ...bk.map((b) => (lane.key === 'tool' ? b.tools : b.requests)));
      lanesInfo.push(lane.key);
      bk.forEach((b, i) => {
        const total = lane.key === 'tool' ? b.tools : b.requests;
        if (!total) return;
        const bad = lane.key === 'tool' ? b.bad : b.rejected;
        const hh = Math.max(3, ((laneH - 4) * total) / maxV);
        const badH = bad ? Math.max(3, (hh * bad) / total) : 0;
        const x = labelW + i * slotW + 0.5, w = Math.max(1, slotW - 1.5);
        const g = svg('g', { class: 'tl-bar tl-bar-' + lane.key });
        g.append(svg('title', {}, document.createTextNode(minuteFmt.format(new Date(slotTime(i))) + ' to ' + minuteFmt.format(new Date(slotTime(i + 1))) + ' ' + window.ATTime.zoneShort(new Date(slotTime(i))) + ': ' +
          (lane.key === 'tool' ? plural(total, 'tool call') + (bad ? ', ' + bad + ' refused or failed' : '') : plural(total, 'gateway request') + (bad ? ', ' + bad + ' refused' : '')))));
        if (hh - badH > 0) g.append(svg('rect', { class: 'tl-fill', x, y: y0 + laneH - (hh - badH), width: w, height: hh - badH, rx: 1.5 }));
        if (badH) g.append(svg('rect', { class: 'tl-bad', x, y: y0 + laneH - hh, width: w, height: badH, rx: 1.5 }));
        el.append(g);
      });
    });
    // the axis: where it starts, the middle and where it ends
    const ay = lanes.length * (laneH + laneGap) + 13;
    [[0, 'start'], [0.5, 'middle'], [1, 'end']].forEach(([f, anchor]) => {
      const t = new Date(first + (last - first) * f);
      el.append(svg('text', { class: 'tl-axis', x: labelW + plotW * f, y: ay, 'text-anchor': anchor }, svg('title', {}, document.createTextNode(window.ATTime.full(t))), document.createTextNode(timeFmt.format(t))));
    });
    // a press on the chart jumps to that time in the list
    const hit = svg('rect', { class: 'tl-hit', x: labelW, y: 0, width: plotW, height: height - axisH });
    hit.addEventListener('click', (e) => {
      const r = hit.getBoundingClientRect();
      const f = Math.min(1, Math.max(0, (e.clientX - r.left) / r.width));
      onJump(first + (last - first) * f);
    });
    el.append(hit);
    const counts = ['tool', 'gateway'].filter((k) => data.counts[k]).map((k) => num(data.counts[k]) + (k === 'tool' ? ' tool calls' : ' gateway minutes'));
    el.setAttribute('aria-label', 'Activity from ' + timeFmt.format(new Date(first)) + ' to ' + timeFmt.format(new Date(last)) + (counts.length ? ': ' + counts.join(', ') : '') + '. The list below has every event.');
    host.append(el);
    return { setBand(t0, t1) {
      const x0 = labelW + plotW * Math.min(1, Math.max(0, (t0 - first) / (last - first)));
      const x1 = labelW + plotW * Math.min(1, Math.max(0, (t1 - first) / (last - first)));
      band.setAttribute('x', x0);
      band.setAttribute('width', Math.max(2, x1 - x0));
    } };
  }

  // ---------- the page ----------

  // sourceChip: one source in the strip, with a word for its state (never only a colour or a glyph). A source that is
  // not recorded is a button: it opens what is missing, why and the command that records it, right under the strip,
  // so that the events (what the page is for) start high on the page and the teaching is one click away.
  function sourceChip(s, open, toggle) {
    const ok = s.state === 'recorded';
    const inner = [h('span', { class: 'tl-src-icon', 'aria-hidden': 'true' }, icon(ok ? 'check' : 'minus', 12)),
      h('span', { class: 'tl-src-label', text: s.label }),
      h('span', { class: 'tl-src-state', text: ok ? num(s.count) : 'not recorded' })];
    if (ok || s.kind === 'process') return h('li', { class: 'tl-chip-src', 'data-state': ok ? 'ok' : 'missing', title: s.where || null }, inner);
    return h('li', { class: 'tl-chip-src', 'data-state': 'missing', 'data-open': open ? '' : null },
      h('button', { type: 'button', class: 'tl-src-btn', 'aria-expanded': String(open), 'aria-controls': 'tl-miss-' + s.kind, 'data-fk': 'src-' + s.kind,
        title: 'How to record ' + s.label.toLowerCase(), onclick: () => toggle(s.kind) }, inner, icon('chevron', 12)));
  }

  // sourceMissing: what is missing, why, and the command that records it.
  function sourceMissing(s) {
    return h('li', { class: 'tl-miss', id: 'tl-miss-' + s.kind },
      h('strong', { text: s.label + ': not recorded' }),
      h('p', { class: 'small', text: s.why || '' }),
      s.command ? AT.cmdBlock(s.command, 'the command') : null);
  }

  function mount() {
    const id = route().arg;
    const params = route().params;
    const st = {
      kinds: new Set((params.get('kinds') || '').split(',').filter((k) => M.KIND_KEYS.includes(k))),
      q: params.get('q') || '', attention: params.get('attn') === '1',
      open: new Map(), selKey: null, active: -1, rows: [], filtered: [], data: null, first: 0, drawn: '', rowH: 40, tick: 0,
    };

    const crumb = h('a', { class: 'crumb', href: '#/agents' }, icon('back', 14), 'Agents');
    const title = h('h1', { tabindex: '-1', text: 'Activity timeline' });
    const chips = h('span', { class: 'ag-verdict' });
    const sub = h('p', { class: 'page-sub' });
    const actions = h('div', { class: 'page-head-actions' });
    const head = h('div', { class: 'page-head ag-head' }, crumb, h('div', { class: 'ag-title' }, title, chips), actions, sub);
    const cardHost = h('div', {});
    const srcHost = h('div', { class: 'tl-sources' });
    const chartHost = h('div', { class: 'tl-chart', hidden: true });
    const chartCard = h('section', { class: 'card tl-chart-card', 'aria-label': 'Activity over time and its sources' }, chartHost, srcHost);
    const listHost = h('div', {});
    const body = h('div', { class: 'ag-body tl-body' }, AT.skeleton('card'), AT.skeleton('card'));
    root.append(head, body);
    AT.pageKeys = [[['↑', '↓'], 'Move through the events'], [['←', '→'], 'Close or open a group'], [['Enter'], 'Open or close a group'],
      [['Home', 'End'], 'First or last event'], [['/'], 'Search the events'], [['Backspace'], 'Back to the agent list']];
    const onKey = (e) => {
      if (!head.isConnected) { document.removeEventListener('keydown', onKey); return; }
      if (e.key !== 'Backspace' || e.ctrlKey || e.metaKey || e.altKey || document.querySelector('dialog[open]')) return;
      if (e.target && e.target.closest && e.target.closest('input, textarea, select')) return;
      e.preventDefault();
      location.hash = '#/agents';
    };
    document.addEventListener('keydown', onKey);

    // ----- the list -----
    const scroller = h('div', { class: 'tl-scroll', role: 'tree', tabindex: '0', 'aria-label': 'Events of this launch, oldest first', 'aria-orientation': 'vertical' });
    const inner = h('div', { class: 'tl-inner' });
    const win = h('div', { class: 'tl-win' });
    inner.append(win);
    scroller.append(inner);
    const none = h('p', { class: 'tl-none muted', hidden: true, text: 'No event matches these filters.' });
    const detail = h('aside', { class: 'tl-detail card', 'aria-label': 'Event details' });
    const countEl = h('span', { class: 'tl-count muted', role: 'status' });
    let chart = null;
    let chartW = 0;
    let raf = 0;

    function persist() {
      const q = new URLSearchParams();
      if (st.kinds.size) q.set('kinds', [...st.kinds].join(','));
      if (st.q) q.set('q', st.q);
      if (st.attention) q.set('attn', '1');
      const next = '#/agent/' + encodeURIComponent(id) + (q.toString() ? '?' + q.toString() : '');
      if (location.hash !== next) history.replaceState(null, '', next);
    }

    function measure() {
      const v = parseFloat(getComputedStyle(scroller).getPropertyValue('--tl-row'));
      if (v > 0) st.rowH = v;
    }

    function selectedRow() { return st.active >= 0 ? st.rows[st.active] : null; }

    function rowEl(row, idx) {
      const ev = row.type === 'group' ? row.first : row.ev;
      const kind = row.type === 'group' ? 'tool' : ev.kind;
      const tn = rowTone(row);
      const [t, s] = rowText(row);
      const el = h('div', {
        class: 'tl-row' + (idx === st.active ? ' is-active' : ''), role: 'treeitem', id: 'tlr-' + idx, 'data-idx': idx, 'data-kind': kind, 'data-type': row.type,
        'data-tone': tn || null, 'aria-level': row.level, 'aria-posinset': row.pos, 'aria-setsize': row.size, 'aria-selected': String(idx === st.active),
        'aria-expanded': row.type === 'group' ? String(row.open) : null,
      },
      h('time', { class: 'tl-time', datetime: ev.t, title: zoneOf(ev), text: clockOf(ev) }),
      h('span', { class: 'tl-rail', 'aria-hidden': 'true' }, h('span', { class: 'tl-dot' }, icon(row.type === 'group' ? (row.open ? 'arrow' : 'chevron') : KIND[kind].icon, 12))),
      h('span', { class: 'tl-main' }, h('span', { class: 'tl-title', text: t }), s ? h('span', { class: 'tl-sum', text: s }) : null),
      h('span', { class: 'tl-end' }, rowBadge(row)));
      el.style.height = st.rowH + 'px';
      return el;
    }

    function draw(force) {
      const total = st.rows.length;
      // The box is as tall as its rows, up to a limit, so its height is read after the rows' height is set.
      inner.style.height = total * st.rowH + 'px';
      const [a, b] = M.windowRange(scroller.scrollTop, scroller.clientHeight, st.rowH, total, 6);
      const sig = a + ':' + b + ':' + st.active + ':' + st.tick;
      if (!force && sig === st.drawn) return;
      st.drawn = sig;
      win.style.transform = 'translateY(' + a * st.rowH + 'px)';
      const kids = [];
      for (let i = a; i < b; i++) kids.push(rowEl(st.rows[i], i));
      win.replaceChildren(...kids);
      if (st.active >= 0 && st.active < total) scroller.setAttribute('aria-activedescendant', 'tlr-' + st.active); else scroller.removeAttribute('aria-activedescendant');
      updateBand();
    }

    function updateBand() {
      if (!chart || !st.rows.length) return;
      const a = Math.min(st.rows.length - 1, Math.floor(scroller.scrollTop / st.rowH));
      const b = Math.min(st.rows.length - 1, Math.max(a, Math.ceil((scroller.scrollTop + scroller.clientHeight) / st.rowH) - 1));
      const t = (r) => Date.parse((r.type === 'group' ? r.first : r.ev).t);
      chart.setBand(t(st.rows[a]), t(st.rows[b]));
    }

    function schedule() {
      if (raf) return;
      raf = requestAnimationFrame(() => { raf = 0; draw(false); });
    }

    function ensureVisible(idx) {
      const top = idx * st.rowH, bottom = top + st.rowH;
      if (top < scroller.scrollTop) scroller.scrollTop = top;
      else if (bottom > scroller.scrollTop + scroller.clientHeight) scroller.scrollTop = bottom - scroller.clientHeight;
    }

    function setActive(idx, opts) {
      const o = opts || {};
      if (idx < 0 || idx >= st.rows.length) idx = st.rows.length ? Math.max(0, Math.min(idx, st.rows.length - 1)) : -1;
      st.active = idx;
      st.selKey = idx >= 0 ? M.rowKey(st.rows[idx]) : null;
      if (idx >= 0 && !o.noScroll) ensureVisible(idx);
      draw(true);
      detail.replaceChildren(h('h2', { class: 'tl-d-title', text: 'Details' }), detailFor(selectedRow(), st.first));
    }

    function rebuildRows(keepKey) {
      const key = keepKey === undefined ? st.selKey : keepKey;
      const f = { kinds: st.kinds, q: st.q, attention: st.attention };
      st.filtered = M.filterEvents(st.data.events, f);
      st.rows = M.buildRows(st.filtered, st.open, st.data.counts.tool || 0);
      none.hidden = st.rows.length > 0;
      scroller.hidden = st.rows.length === 0;
      let idx = M.indexOfKey(st.rows, key);
      if (idx < 0 && st.rows.length) idx = Math.min(Math.max(st.active, 0), st.rows.length - 1);
      countEl.textContent = st.filtered.length === st.data.events.length ? num(st.data.events.length) + ' events' : num(st.filtered.length) + ' of ' + num(st.data.events.length) + ' events';
      st.tick++;
      setActive(idx, { noScroll: true });
    }

    function toggleGroup(gid, open) {
      st.open.set(gid, open);
      rebuildRows(gid);
    }

    scroller.addEventListener('scroll', schedule, { passive: true });
    scroller.addEventListener('keydown', (e) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      const page = Math.max(1, Math.floor(scroller.clientHeight / st.rowH) - 1);
      const r = M.nav(st.rows, st.active, e.key, page);
      if (!r) return;
      e.preventDefault();
      if (r.toggle) { toggleGroup(r.toggle.id, r.toggle.open); return; }
      if (r.index !== st.active) setActive(r.index);
    });
    scroller.addEventListener('click', (e) => {
      const el = e.target.closest('.tl-row');
      if (!el) return;
      const idx = Number(el.dataset.idx);
      const row = st.rows[idx];
      if (!row) return;
      if (row.type === 'group') { st.active = idx; toggleGroup(row.id, !row.open); } else setActive(idx);
      scroller.focus({ preventScroll: true });
      if (window.matchMedia('(max-width: 960px)').matches) detail.scrollIntoView({ block: 'nearest' });
    });

    // ----- the toolbar -----
    function kindChip(k) {
      const b = h('button', { type: 'button', class: 'chip tl-chip', 'aria-pressed': 'false', 'data-kind': k.key }, icon(k.icon, 13), k.label, ' ', h('span', { class: 'n', text: '' }));
      b.addEventListener('click', () => {
        if (st.kinds.has(k.key)) st.kinds.delete(k.key); else st.kinds.add(k.key);
        persist();
        syncChips();
        rebuildRows();
      });
      return b;
    }
    const kindChips = M.KINDS.map(kindChip);
    const attn = h('button', { type: 'button', class: 'chip tl-chip', 'aria-pressed': String(st.attention), 'data-kind': 'attention' }, icon('bang', 13), 'Needs a look', ' ', h('span', { class: 'n', text: '' }));
    attn.addEventListener('click', () => { st.attention = !st.attention; persist(); syncChips(); rebuildRows(); });
    function syncChips() {
      if (!st.data) return;
      const c = st.data.counts;
      for (const b of kindChips) {
        const k = b.dataset.kind;
        const n = c[k] || 0;
        b.querySelector('.n').textContent = n ? num(n) : '0';
        b.setAttribute('aria-pressed', String(st.kinds.has(k)));
        b.classList.toggle('is-zero', !n);
      }
      attn.setAttribute('aria-pressed', String(st.attention));
      attn.querySelector('.n').textContent = String(st.data.events.filter(M.needsLook).length);
      fold.setActive(st.kinds.size + (st.attention ? 1 : 0));
    }
    const search = AT.searchBox('Search the events', 'Search events', st.q, (v) => { st.q = v.trim(); persist(); rebuildRows(); });
    const chipRow = h('div', { class: 'chips tl-chips', role: 'group', 'aria-label': 'Kinds of events' }, kindChips, attn);
    const expandAll = AT.button('Open all', () => { for (const r of st.rows) if (r.type === 'group') st.open.set(r.id, true); rebuildRows(); }, { ghost: true, title: 'Open every group of tool calls' });
    const collapseAll = AT.button('Close all', () => { for (const r of st.rows) if (r.type === 'group') st.open.set(r.id, false); rebuildRows(); }, { ghost: true, title: 'Close every group of tool calls' });
    const fold = AT.filterToggle([chipRow]);
    const toolbar = h('div', { class: 'toolbar tl-toolbar' }, search, fold.el, chipRow, h('div', { class: 'toolbar-end' }, countEl, expandAll, collapseAll));

    function jump(t) {
      if (!st.rows.length) return;
      const i = M.indexAtTime(st.rows, t);
      scroller.scrollTop = Math.max(0, i * st.rowH - scroller.clientHeight / 3);
      setActive(i, { noScroll: true });
    }

    const listCard = h('div', { class: 'tl-grid' },
      h('section', { class: 'card tl-list', 'aria-label': 'Timeline' }, h('div', { class: 'card-body tl-list-head' }, toolbar), scroller, none), detail);
    listHost.append(listCard);

    // ----- the header, the card and the sources -----
    function renderHeader(d) {
      const c = d.card;
      const name = c.agent || 'agent';
      title.textContent = name;
      document.title = name + ' timeline · agent-tag dashboard';
      const stateTone = { running: ['good', 'Running'], ended: ['neutral', 'Ended'], refused: ['bad', 'Refused'], unknown: ['neutral', 'Start not recorded'] }[c.state] || ['neutral', c.state];
      const cat = c.verdict ? AT.badge(AT.catOf({ verdict: c.verdict, mine: c.mine })) : null;
      chips.replaceChildren(...[cat, tone(stateTone[0], stateTone[1])].filter(Boolean));
      const span = c.started && (c.ended || d.time) ? Date.parse(c.ended || d.time) - Date.parse(c.started) : 0;
      sub.replaceChildren(...[
        h('span', { text: 'launch ' + shortId(d.launch_id) }),
        c.host ? h('span', { text: 'on ' + c.host }) : null,
        c.started ? h('span', {}, 'started ', AT.timeEl(c.started, AT.ago(c.started))) : null,
        span > 0 ? h('span', { text: (c.ended ? 'ran ' : 'running for ') + M.duration(span) }) : null,
      ].filter(Boolean).flatMap((x, i) => (i ? [h('span', { class: 'dot', 'aria-hidden': 'true', text: '·' }), x] : [x])));
      const run = c.running;
      actions.replaceChildren(...[
        copyButton(d.launch_id, 'the launch id'),
        h('a', { class: 'btn', href: '#/launches?q=' + encodeURIComponent(d.launch_id) }, 'Launch log'),
        run ? h('a', { class: 'btn', href: '#/agent?k=' + encodeURIComponent([run.device, run.pid, run.start].join('|')) }, 'Running agent') : null,
        h('a', { class: 'btn', href: '#/agents' + (c.tag_id ? '?q=' + encodeURIComponent(c.tag_id) : '') }, 'Agents')].filter(Boolean));
      actions.firstChild.className = 'btn copy';
      actions.firstChild.textContent = 'Copy launch id';
    }

    function renderCard(d) {
      const c = d.card;
      const pairs = [
        ['Owner', c.owner], ['Purpose', c.purpose], ['Agent', [c.agent, c.kind && c.kind !== c.agent ? '(' + c.kind + ')' : ''].filter(Boolean).join(' ')],
        ['Tag', c.tag_id ? h('a', { href: '#/tags?id=' + encodeURIComponent(c.tag_id), class: 'mono', title: c.tag_id, text: shortId(c.tag_id) }) : ''],
        ['Mode', c.launch], ['Account', c.user], ['Host', c.host],
        ['Tool scope', AT.scopeView(c.tool_scope)], ['Command', c.command ? h('span', { class: 'mono clamp', text: c.command }) : ''], ['Gateway', c.gateway],
        ['Exit code', c.exit_code != null ? String(c.exit_code) : ''],
        ['Sub-agent', c.sub_agent], ['Chain', (c.chain || []).join(' → ')], ['Framework ids', (c.frameworks || []).length ? h('span', { class: 'fw-ids' }, c.frameworks.map((id) => AT.frameworkLink(id, AT.app.frameworks))) : ''],
      ];
      const dl = h('dl', { class: 'tl-facts' }, pairs.filter((p) => p[1]).map((p) => h('div', { class: 'tl-fact', 'data-wide': ['Purpose', 'Command', 'Gateway', 'Chain', 'Framework ids', 'Tool scope'].includes(p[0]) ? '' : null, 'data-scope': p[0] === 'Tool scope' ? '' : null }, h('dt', { text: p[0] }), h('dd', { class: p[0] === 'Gateway' ? 'mono' : null }, p[1]))));
      cardHost.replaceChildren(h('section', { class: 'card tl-card', 'aria-label': 'Agent card' },
        h('div', { class: 'card-body' }, dl.childElementCount ? dl : h('p', { class: 'muted', text: 'The logs name no owner, tag or purpose for this launch.' }))));
    }

    // The sources whose "how to record it" is open stay open through a refresh.
    const openSrc = new Set();
    let srcData = null;
    function toggleSource(kind) {
      if (openSrc.has(kind)) openSrc.delete(kind); else openSrc.add(kind);
      renderSources(srcData);
      const again = srcHost.querySelector('[data-fk="src-' + kind + '"]');
      if (again) again.focus({ preventScroll: true });
    }

    function renderSources(d) {
      srcData = d;
      const missing = d.sources.filter((s) => s.state !== 'recorded' && s.kind !== 'process');
      const trunc = Object.entries(d.truncated || {}).map(([k, n]) => 'The ' + n + ' oldest ' + (KIND[k] ? KIND[k].label.toLowerCase() : k) + ' events are not shown.');
      const shown = missing.filter((s) => openSrc.has(s.kind));
      const hint = missing.length ? h('span', { class: 'tl-src-hint muted small', text: missing.length === 1 ? 'Press the source with an arrow to see how to record it.' : 'Press a source with an arrow to see how to record it.' }) : null;
      srcHost.replaceChildren(...[
        h('div', { class: 'tl-src-row' }, h('h2', { class: 'tl-src-title', text: 'Sources' }),
          h('ul', { class: 'tl-src', 'aria-label': 'Sources and what each recorded' }, d.sources.map((s) => sourceChip(s, openSrc.has(s.kind), toggleSource))), hint,
          h('span', { class: 'tl-zone muted small', title: window.ATTime.local(new Date()) + ' · ' + window.ATTime.utcText(new Date()), text: 'Times in ' + window.ATTime.zoneShort(new Date()) }) ),
        shown.length ? h('ul', { class: 'tl-missing', 'aria-label': 'How to record the sources that are not recorded' }, shown.map(sourceMissing)) : null,
        trunc.length ? h('p', { class: 'muted small', text: trunc.join(' ') }) : null].filter(Boolean));
    }

    function renderChart(d, force) {
      chartHost.hidden = false;
      const w = Math.floor(chartHost.clientWidth || 640);
      if (!force && w === chartW && chart) return;
      chartW = w;
      chart = drawChart(chartHost, d, Math.max(280, w), jump);
      chartHost.hidden = !chart;
      updateBand();
    }

    // The chart and the windows follow the width of the page; a change of height alone (the page grew) is not news.
    let ro = null;
    let seenW = 0;
    if (window.ResizeObserver) {
      ro = new ResizeObserver(() => {
        if (!head.isConnected) { ro.disconnect(); return; }
        const w = root.clientWidth;
        if (w === seenW) return;
        seenW = w;
        measure();
        if (st.data) { renderChart(st.data, false); draw(true); }
      });
      ro.observe(root);
    }

    let sig = '';
    return (d) => {
      if (d.missing) {
        title.textContent = 'No record of this launch';
        chips.replaceChildren();
        actions.replaceChildren(h('a', { class: 'btn', href: '#/launches' }, 'Open the launch log'));
        sub.textContent = 'The launch ' + shortId(d.id) + ' is in none of the logs this dashboard reads, and no agent runs under it. ' + d.missing;
        document.title = 'Timeline not found · agent-tag dashboard';
        if (sig !== 'missing') {
          sig = 'missing';
          st.data = null;
          body.replaceChildren(emptyState('Nothing recorded under this launch id', 'The link may be from another machine, or the logs were rotated away. The launch log lists the launches this machine knows.', null,
            { icon: 'pulse', action: { label: 'Open the launch log', href: '#/launches' } }));
        }
        return;
      }
      const tl = d.tl;
      const next = JSON.stringify(tl);
      if (next === sig) return;
      const firstDraw = sig === '' || sig === 'missing';
      sig = next;
      st.data = tl;
      const f0 = tl.events.find((e) => e.kind !== 'config');
      st.first = Date.parse(tl.card.started || (f0 ? f0.t : tl.time));
      renderHeader(tl);
      if (firstDraw) body.replaceChildren(cardHost, chartCard, listHost);
      renderCard(tl);
      renderSources(tl);
      measure();
      renderChart(tl, true);
      syncChips();
      if (!tl.events.length) {
        listHost.replaceChildren(emptyState('Nothing to put on a timeline yet', 'This launch has no event in the logs this dashboard reads. The sources above say which log to turn on.', null, { icon: 'pulse' }));
        return;
      }
      if (!listHost.contains(listCard)) listHost.replaceChildren(listCard);
      rebuildRows();
      if (firstDraw && st.active < 0 && st.rows.length) setActive(0, { noScroll: true });
    };
  }

  AT.routes.timeline = { title: 'Timeline', load, mount, nav: 'agents', hidden: true };
})();
