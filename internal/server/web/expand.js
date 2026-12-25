// Table rows that open to show which endpoints they are about. The endpoints
// are only fetched for open rows.
//
// fetch(key) returns [{ text, endpoints }]: what is installed, and where.
// redraw() draws the table again, using button() and row().
export function endpointExpander({ $, esc, icon, plural }, el, fetch, redraw) {
  const open = new Map(); // key to { endpoints } or { error }, or null while loading
  const load = async (key) => {
    let d;
    try {
      const byId = new Map();
      for (const { text, endpoints } of await fetch(key)) {
        for (const e of endpoints) {
          if (!byId.has(e.id)) byId.set(e.id, { id: e.id, hostname: e.hostname, installed: [] });
          byId.get(e.id).installed.push(text);
        }
      }
      d = { endpoints: [...byId.values()].sort((a, b) => a.hostname.localeCompare(b.hostname)) };
    } catch (e) { d = { error: e.message }; }
    // The row may have been closed, or the page left, in the meantime.
    if (!el.isConnected || !open.has(key) || JSON.stringify(open.get(key)) === JSON.stringify(d)) return;
    open.set(key, d);
    draw();
  };
  // Drawing replaces the table, so keep the focus on the same button.
  const draw = () => {
    const at = document.activeElement, key = at?.closest?.('[data-exp]')?.dataset.exp;
    redraw();
    if (key !== undefined && !at.isConnected) $(`[data-exp="${CSS.escape(key)}"]`, el)?.focus();
  };
  el.addEventListener('click', (e) => {
    const key = e.target.closest('[data-exp]')?.dataset.exp;
    if (key === undefined) return;
    if (!open.delete(key)) { open.set(key, null); load(key); }
    draw();
  });
  const content = (d) => {
    if (!d) return '<span class="faint">Loading…</span>';
    if (d.error) return `<span class="faint">${esc(d.error)}</span>`;
    return `<div class="chips">${d.endpoints.map((e) => `<a class="chip" href="#/endpoints/${esc(e.id)}" title="${esc(e.installed.join('\n'))}">${esc(e.hostname)}</a>`).join('')}</div>`;
  };
  return {
    button: (key, count, name) => `<button class="btn btn-sm btn-ghost num" data-exp="${esc(key)}" type="button" aria-expanded="${open.has(key)}" aria-label="${plural(count, 'endpoint')} with ${esc(name)}" style="margin:-4px -6px -4px 0;padding-right:5px">${icon('caret', `caret${open.has(key) ? ' open' : ''}`)}${count}</button>`,
    row: (key, cols) => (open.has(key) ? `<tr class="expand-row"><td colspan="${cols}">${content(open.get(key))}</td></tr>` : ''),
    // Fetches the open rows among these again.
    refresh: (keys) => Promise.all(keys.filter((k) => open.has(k)).map(load)),
  };
}
