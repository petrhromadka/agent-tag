// agent-tag dashboard: loading, routing and live refresh.
// Plain JavaScript, no dependencies, nothing loaded from another origin. All text reaches the
// page through textContent, never as markup.
//
// Built to be cheap for the machine it watches and quick for the person looking at it:
//  - a page is mounted at once (its own skeleton shows) while its data loads, and the data of the
//    meta call is fetched alongside it, not before it;
//  - the data every page loaded last is kept, so a route change paints at once and refreshes in the
//    background; after the first paint the other pages' data is fetched quietly, one at a time;
//  - nothing polls while the tab is hidden, and polling backs off while the server cannot be reached;
//  - API GETs are sent with cache mode no-cache, so the browser revalidates with the ETag the server
//    gives (a 304 has no body) instead of downloading what did not change, and identical requests
//    that are in flight at once share one.
'use strict';

(() => {
  const AT = window.AT;
  const { REFRESH_MS, errorBox, root, app, route } = AT;
  const ROUTES = AT.routes;

  // ---------- requests ----------

  // Pages call fetch through AT.api, which asks for cache mode no-store: the browser then neither keeps
  // a response nor revalidates one. For same-origin API reads that is turned into no-cache (keep it,
  // but ask the server before every use; the server checks the token each time), and two requests for
  // the same URL at once become one.
  const nativeFetch = window.fetch.bind(window);
  const inflight = new Map();
  window.fetch = (input, init) => {
    const method = ((init && init.method) || 'GET').toUpperCase();
    if (typeof input !== 'string' || !input.startsWith('/api/') || method !== 'GET') return nativeFetch(input, init);
    let p = inflight.get(input);
    if (!p) {
      p = nativeFetch(input, { ...init, cache: 'no-cache' });
      inflight.set(input, p);
      const done = () => { if (inflight.get(input) === p) inflight.delete(input); };
      p.then(done, done);
    }
    return p.then((res) => res.clone());
  };

  // ---------- the live indicator ----------

  // core.js renders the connection pill from what this file sets on #live: data-state (ok or error),
  // aria-pressed (set on click), the label text ("Signed out" is told apart there), and the title, which
  // is rewritten on every successful refresh and is the freshness signal.
  const live = document.getElementById('live');
  const liveLabel = document.getElementById('live-label');

  function setLive(state, text) {
    live.dataset.state = state;
    liveLabel.textContent = text;
  }

  function stamp() { return 'Updated ' + AT.clockFmt.format(new Date()); }

  function describe() {
    live.title = stamp() + (app.live ? '. Press to pause live updates.' : '. Press to resume live updates.');
    live.setAttribute('aria-label', 'Live updates');
    live.setAttribute('aria-description', stamp());
  }

  // staleNotice: the server could not scan and sent the last good scan, marked so. Say so on the page.
  function staleNotice(data) {
    const scan = data && (data.stale ? data : data.scan && data.scan.stale ? data.scan : null);
    if (!scan) return null;
    const box = AT.h('div', { class: 'notice bad error-box', role: 'alert' },
      AT.h('strong', { text: 'The latest scan failed. ' }),
      'These are the results of the last good scan (' + AT.clock(scan.time) + ')' + (scan.stale_error ? ': ' + scan.stale_error : '.'));
    return box;
  }

  // setNotice shows the one error or stale-scan notice of a page (or none). The notices are alerts, so one
  // that says the same as the one on the page is left alone: replacing it would read it out again at every
  // refresh, every five seconds, for as long as the problem lasts.
  function setNotice(box) {
    const old = root.querySelector('.error-box');
    if (old && box && old.textContent === box.textContent) return;
    if (old) old.remove();
    if (!box) return;
    box.classList.add('error-box');
    const head = root.querySelector('.page-head');
    if (head) head.after(box); else root.prepend(box);
  }

  // ---------- data of the pages ----------

  // last holds, per page, what it loaded last: a route change shows it at once and refreshes behind it.
  const last = new Map();
  const REUSE_MS = 2 * 60 * 1000;

  async function loadRoute(name) {
    try {
      return await ROUTES[name].load();
    } catch (e) {
      if (['report', 'gateway', 'fleet', 'hosts', 'changes'].includes(name) && e.status === 404) return { unconfigured: true };
      throw e;
    }
  }

  let seq = 0;
  let failures = 0;

  async function show(first) {
    const { name } = route();
    const def = ROUTES[name];
    const mine = ++seq;
    if (first) {
      app.sig = '';
      app.update = null;
      root.replaceChildren();
      app.update = def.mount();
      document.title = def.title + ' · agent-tag dashboard';
      window.scrollTo(0, 0);
      // A route change moves the keyboard to the new page's heading, so a screen reader reads the
      // page name and the next Tab starts at the top of the page. Not on the first load.
      const h1 = root.querySelector('h1');
      if (h1 && app.focusAfterNav) h1.focus({ preventScroll: true });
      app.focusAfterNav = true;
      for (const a of document.querySelectorAll('.nav a')) {
        if (a.dataset.route === name) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
      }
      const prev = last.get(name);
      if (prev && Date.now() - prev.at < REUSE_MS) {
        app.sig = prev.sig;
        app.update(prev.data);
      } else {
        root.setAttribute('aria-busy', 'true'); // until the first data (or an error) is in
      }
    }
    try {
      const data = await loadRoute(name);
      if (mine !== seq) return;
      failures = 0;
      root.removeAttribute('aria-busy');
      const now = Date.now();
      const sig = JSON.stringify(data);
      last.set(name, { data, sig, at: now });
      if (sig !== app.sig) {
        app.sig = sig;
        app.update(data);
      }
      setNotice(staleNotice(data));
      setLive('ok', app.live ? 'Live' : 'Paused');
      describe();
    } catch (e) {
      if (mine !== seq) return;
      failures++;
      root.removeAttribute('aria-busy');
      setLive('error', e.status === 401 ? 'Signed out' : 'Offline');
      setNotice(errorBox(e));
      if (e.status === 401) failures = 99; // polling cannot fix a missing token
    }
  }

  // ---------- polling ----------

  // Every REFRESH_MS while the tab is visible and live updates are on; slower after failures
  // (5s, 10s, 20s, 40s, then every minute); not at all for a hidden tab or a rejected token.
  function schedule() {
    clearTimeout(app.timer);
    if (!app.live || document.hidden || failures >= 99) return;
    app.timer = setTimeout(async () => {
      await show(false);
      schedule();
    }, Math.min(REFRESH_MS * 2 ** failures, 60000));
  }

  async function refreshNow() {
    clearTimeout(app.timer);
    await show(false);
    schedule();
  }

  live.addEventListener('click', () => {
    app.live = !app.live;
    live.setAttribute('aria-pressed', String(app.live));
    setLive(live.dataset.state === 'error' ? 'error' : 'ok', live.dataset.state === 'error' ? liveLabel.textContent : app.live ? 'Live' : 'Paused');
    if (app.live) {
      if (failures >= 99) failures = 0;
      refreshNow();
    } else {
      clearTimeout(app.timer);
    }
    describe();
  });

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      clearTimeout(app.timer);
      return;
    }
    if (app.live) {
      if (failures >= 99) failures = 0;
      refreshNow();
    }
  });

  window.addEventListener('online', () => { if (app.live && !document.hidden) { failures = 0; refreshNow(); } });

  // ---------- prefetch ----------

  // After the first paint, fetch what the other pages show, one page at a time and only when idle, so a
  // click on a tab finds its data already here. The server answers from its caches (a scan is shared).
  let prefetched = false;
  function prefetch() {
    if (prefetched) return;
    prefetched = true;
    const names = Object.keys(ROUTES).filter((n) => n !== route().name);
    const next = async () => {
      const name = names.shift();
      if (!name) return;
      if (!document.hidden && failures === 0) {
        try {
          const data = await loadRoute(name);
          last.set(name, { data, sig: JSON.stringify(data), at: Date.now() });
        } catch (e) { /* the page shows the error when it is opened */ }
      }
      idle(next);
    };
    idle(next);
  }

  function idle(fn) {
    if (window.requestIdleCallback) window.requestIdleCallback(fn, { timeout: 2000 });
    else setTimeout(fn, 300);
  }

  // ---------- routing ----------

  async function navigate() {
    await show(true);
    schedule();
    prefetch();
  }

  // Only a route (#/agents?cat=mine) is a page. Any other hash (the skip link's #main) is an anchor
  // and must not rebuild the page.
  window.addEventListener('hashchange', () => {
    if (location.hash && !location.hash.startsWith('#/')) return;
    navigate();
  });

  // The skip link moves the keyboard to the page content without touching the hash, which is the route.
  const skip = document.querySelector('.skip');
  if (skip) {
    skip.addEventListener('click', (e) => {
      e.preventDefault();
      root.focus();
      root.scrollIntoView({ block: 'start' });
    });
  }

  // ---------- start ----------

  // The page does not wait for the meta call: the header and footer fill in when it answers.
  AT.api('/api/meta').then((meta) => {
    app.meta = meta;
    document.getElementById('device').textContent = meta.device;
    document.getElementById('foot-meta').textContent = 'agent-tag ' + meta.version + ' · state ' + meta.home;
  }, () => { /* the page shows the error */ });
  navigate();
})();
