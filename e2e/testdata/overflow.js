// The layout check of TestDashboardLayout (e2e/dashboard_layout_test.go), run in the page: the layout
// is wider than the window (the page scrolls sideways, or the browser zooms out), or an element ends
// past the window or past its own card without being inside a box that scrolls or clips it.
// It evaluates to a JSON string: {"vw", "scrollWidth", "offenders": ["tag.class right=N"]}.
(() => {
  const vw = window.innerWidth;
  const clipped = (el, stop) => {
    for (let p = el.parentElement; p && p !== stop && p !== document.body; p = p.parentElement) {
      const ox = getComputedStyle(p).overflowX;
      if (ox === 'auto' || ox === 'scroll' || ox === 'hidden' || ox === 'clip') return true;
    }
    return false;
  };
  const name = (el, r) => el.tagName.toLowerCase() + (typeof el.className === 'string' && el.className.trim() ? '.' + el.className.trim().split(/\s+/).join('.') : '') + ' right=' + Math.round(r.right) + ' "' + el.textContent.trim().replace(/\s+/g, ' ').slice(0, 60) + '"';
  const hits = [];
  for (const el of document.body.querySelectorAll('*')) {
    if (el.closest('svg') && el.tagName.toLowerCase() !== 'svg') continue;
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden' || cs.position === 'fixed') continue;
    const r = el.getBoundingClientRect();
    // the skip link and the screen-reader text are placed off screen on purpose
    if (r.width <= 1 || r.height <= 1 || el.classList.contains('sr-only') || el.classList.contains('skip')) continue;
    if (r.right > vw + 0.5 && !clipped(el, null)) {
      hits.push([el, name(el, r)]);
      continue;
    }
    // text that does not fit its own box (a long word, a path) and is not clipped or scrolled
    if (cs.display !== 'inline' && cs.overflowX === 'visible' && el.scrollWidth > el.clientWidth + 1 && el.clientWidth > 0 && !clipped(el, null) && !el.matches('table, thead, tbody, tr')) {
      hits.push([el, name(el, r) + ' (text wider than its box: ' + el.scrollWidth + ' > ' + el.clientWidth + ')']);
      continue;
    }
    const card = el.closest('.card');
    if (card && card !== el && r.right > card.getBoundingClientRect().right + 1 && !clipped(el, card.parentElement)) hits.push([el, name(el, r) + ' (past its card)']);
  }
  // the innermost elements only: a box that is wide because its child is wide is not a second finding
  const out = hits.filter(([el]) => !hits.some(([o]) => o !== el && el.contains(o))).map(([, d]) => d);
  return JSON.stringify({ vw, scrollWidth: document.documentElement.scrollWidth, offenders: out.slice(0, 10), n: out.length });
})()
