// agent-tag dashboard: Agents page.
// Plain JavaScript, no dependencies, nothing loaded from another origin. All text reaches the
// page through textContent, never as markup.
'use strict';

(() => {
  const AT = window.AT;
  const { h, api, root, app, pageHead, notes, plural, ago, clock } = AT;

  // The table reads and writes the filters in the URL hash (#/agents?cat=untagged&q=claude), so
  // a link from the Overview, or one a colleague sends, opens the same view.
  function mountAgents() {
    const head = pageHead('Agents', '');
    // The empty state says when the scan looked, so that "none" can be told from "not looked yet".
    const emptyText = h('p', { text: '' });
    const tbl = AT.agentTable(app.filters.agents, {
      heading: 'Agent list',
      empty: h('div', { class: 'empty' }, h('h2', { text: 'No agents are running' }), emptyText),
    });
    const slot = h('div', {});
    root.append(head.el, slot, ...tbl.el);
    return (scan) => {
      head.sub.textContent = 'A live scan of this machine’s process table: ' + plural(scan.agents.length, 'agent') + ' on ' + scan.device + ', scanned ' + ago(scan.time) + ' in ' + scan.took_ms + ' ms.';
      emptyText.title = window.ATTime.note();
      emptyText.textContent = 'The scan of ' + clock(scan.time) + ' found no known agent in this machine’s process table. Run it as root or administrator to see other accounts’ agents.';
      slot.replaceChildren(notes([...(scan.notes || []), ...(scan.problems || [])]) || '');
      tbl.update(scan.agents);
    };
  }

  AT.routes.agents = { title: 'Agents', load: () => api('/api/scan'), mount: mountAgents };
})();
