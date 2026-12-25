// Software inventory views. app.js passes in its helpers, so the two modules
// don't import each other.
export function softwareViews({ tabs, $, esc, get, ago, fmtTime, plural, onlinePill, poller, toast, expander }) {
  const KINDS = { deb: 'dpkg', rpm: 'rpm', apk: 'apk', windows: 'Windows' };
  const PAGE = 100;
  const search = { q: '', kind: '' }; // kept while moving between pages
  const detailHref = (kind, name) => `#/software/${encodeURIComponent(kind)}/${encodeURIComponent(name)}`;
  const builtFrom = (s) => (s.source && s.source !== s.name ? `from ${s.source}` : '');
  const under = (...bits) => { const t = bits.filter(Boolean).join(', '); return t ? `<div class="faint small">${esc(t)}</div>` : ''; };
  // Runs fn once typing pauses.
  const debounce = (fn, ms = 200) => { let t; const run = () => { clearTimeout(t); t = setTimeout(fn, ms); }; run.stop = () => clearTimeout(t); return run; };
  const moreRow = (cols, shown, total) => (total > shown ? `<tr><td colspan="${cols}" class="faint">Showing ${shown} of ${total}. <button class="btn btn-sm btn-row" data-more type="button">Show more</button></td></tr>` : '');

  // A list that is searched and paged on the server. load(offset, limit) must
  // return {items, total}; answers to outdated searches are dropped.
  function pagedList({ fetch, draw, size = PAGE }) {
    let limit = size, seq = 0;
    const load = async () => {
      const n = ++seq;
      const r = await fetch(limit);
      if (n === seq) draw(r);
    };
    return {
      load,
      reset: () => { limit = size; return load(); },
      more: () => { limit = Math.min(limit + PAGE, 500); return load(); },
    };
  }

  function viewSoftware(el) {
    el.innerHTML = `<div class="band"><div class="page-head"><h1>Software</h1>${tabs('#/software')}<span class="sub" id="sw-sub"></span></div></div><div class="body">
      <div class="toolbar"><input class="search" type="search" placeholder="Name and version, e.g. openssl 3.0" id="sw-q" value="${esc(search.q)}" aria-label="Search software">
        <select id="sw-kind" aria-label="Kind of software"><option value="">All kinds</option></select><span class="faint small" id="sw-n"></span></div>
      <div class="table-wrap"><table><thead><tr><th>Software</th><th class="hide-sm">Kind</th><th>Versions</th><th class="right">Endpoints</th></tr></thead><tbody id="sw-body"></tbody></table></div></div>`;
    let last = null;
    const keyOf = (s) => JSON.stringify([s.kind, s.name]);
    const exp = expander(el, async (key) => {
      const [kind, name] = JSON.parse(key);
      const d = await get(`/api/software/detail?${new URLSearchParams({ kind, name })}`);
      return d.versions.map((v) => ({ text: [v.version || 'Unknown version', v.arch].filter(Boolean).join(', '), endpoints: v.endpoints }));
    }, () => draw(last));
    const draw = (r) => {
      if (!el.isConnected) return;
      last = r;
      const silent = r.endpoints - r.reporting;
      $('#sw-sub').textContent = `Reported by ${r.reporting} of ${plural(r.endpoints, 'endpoint')}`;
      $('#sw-sub').title = silent > 0 ? 'The others run an older agent, or have not collected it yet' : '';
      const kinds = Object.keys(KINDS).filter((k) => r.kinds.includes(k) || k === search.kind);
      const options = `<option value="">All kinds</option>${kinds.map((k) => `<option value="${k}" ${k === search.kind ? 'selected' : ''}>${KINDS[k]}</option>`).join('')}`;
      if (draw.options !== options) { $('#sw-kind').innerHTML = options; draw.options = options; }
      $('#sw-n').textContent = plural(r.total, 'result');
      $('#sw-body').innerHTML = r.items.length ? r.items.map((s) => `<tr>
        <td><a class="name" href="${detailHref(s.kind, s.name)}">${esc(s.name)}</a>${under(builtFrom(s), s.publisher)}</td>
        <td class="muted nowrap hide-sm">${esc(KINDS[s.kind] || s.kind)}</td>
        <td class="mono wrap">${s.versions.map((v) => esc(v.version || 'unknown')).join(', ')}${s.version_count > s.versions.length ? ` <span class="faint">+${s.version_count - s.versions.length}</span>` : ''}</td>
        <td class="right">${exp.button(keyOf(s), s.endpoints, s.name)}</td></tr>${exp.row(keyOf(s), 4)}`).join('') + moreRow(4, r.items.length, Math.min(r.total, 500))
        : `<tr><td colspan="4"><div class="empty">${r.reporting ? 'No software matches.' : '<strong>No software reported yet</strong>Agents send their list shortly after they start. Agents from before this feature need updating first.'}</div></td></tr>`;
    };
    const list = pagedList({ draw, fetch: (limit) => get(`/api/software?${new URLSearchParams({ ...search, limit })}`) });
    const fail = (e) => toast(e.message, 'error');
    const typed = debounce(() => list.reset().catch(fail));
    $('#sw-q').addEventListener('input', (e) => { search.q = e.target.value; typed(); });
    $('#sw-kind').addEventListener('change', (e) => { search.kind = e.target.value; list.reset().catch(fail); });
    el.addEventListener('click', (e) => { if (e.target.closest('[data-more]')) list.more().catch(fail); });
    const stop = poller(async () => {
      await list.load();
      if (last) await exp.refresh(last.items.map(keyOf));
    }, 30000);
    return () => { stop(); typed.stop(); };
  }

  function viewSoftwareDetail(el, kindPart, namePart) {
    const kind = decodeURIComponent(kindPart), name = decodeURIComponent(namePart);
    el.innerHTML = `<div class="band"><div class="crumb"><a href="#/software">Software</a></div><div class="page-head"><h1>${esc(name)}</h1><span class="sub" id="sd-sub"></span></div></div>
      <div class="body" id="sd-body"><div class="muted">Loading…</div></div>`;
    return poller(async () => {
      let d;
      try { d = await get(`/api/software/detail?${new URLSearchParams({ kind, name })}`); } catch (e) {
        if (el.isConnected) $('#sd-body').innerHTML = `<div class="empty"><strong>${esc(e.message)}</strong><a href="#/software">Back to software</a></div>`;
        throw e;
      }
      if (!el.isConnected) return;
      $('#sd-sub').textContent = [`${KINDS[kind] || kind}${kind === 'windows' ? ' program' : ' package'}`, builtFrom(d), d.publisher].filter(Boolean).join(', ');
      $('#sd-body').innerHTML = d.versions.map((v) => `<section><div class="card-head"><h2 class="mono">${esc(v.version || 'Unknown version')}</h2><span class="faint small">${esc([v.arch, plural(v.endpoints.length, 'endpoint')].filter(Boolean).join(', '))}</span></div>
        <div class="table-wrap"><table><thead><tr><th>Endpoint</th><th>Status</th><th class="hide-sm">Collected</th></tr></thead><tbody>
        ${v.endpoints.map((e) => `<tr><td><a class="name" href="#/endpoints/${esc(e.id)}">${esc(e.hostname)}</a></td><td>${e.online ? onlinePill(e) : '<span class="pill faint"><span class="dot"></span>Offline</span>'}</td><td class="faint hide-sm" title="${esc(fmtTime(e.collected_at))}">${ago(e.collected_at)}</td></tr>`).join('')}
        </tbody></table></div></section>`).join('');
    }, 30000);
  }

  // The software panel on an endpoint's page. Returns its cleanup.
  function mountEndpointSoftware(box, id) {
    let q = '';
    box.innerHTML = `<div class="card-head"><h2 data-title>Installed software</h2><span class="faint small" data-when></span><span class="spacer"></span><input type="search" placeholder="Filter software…" aria-label="Filter software"></div>
      <div class="table-wrap"><table><thead><tr><th>Software</th><th>Version</th><th class="hide-sm">Architecture</th><th class="hide-sm">Publisher</th></tr></thead><tbody></tbody></table></div>`;
    const draw = (r) => {
      $('[data-title]', box).textContent = r.count ? `Installed software (${r.count})` : 'Installed software';
      const when = $('[data-when]', box);
      when.textContent = r.collected_at ? `collected ${ago(r.collected_at)}${r.truncated ? ', list cut off because it is too long' : ''}` : '';
      when.title = r.collected_at ? `Collected ${fmtTime(r.collected_at)}. Last change received ${fmtTime(r.changed_at)}` : '';
      $('tbody', box).innerHTML = r.items.length ? r.items.map((s) => `<tr><td><a class="name" href="${detailHref(r.kind, s.name)}">${esc(s.name)}</a>${under(builtFrom(s), s.module && `module ${s.module}`)}</td>
        <td class="mono wrap">${esc(s.version || '–')}</td><td class="muted hide-sm">${esc(s.arch || '–')}</td><td class="faint small hide-sm">${esc(s.publisher || '–')}</td></tr>`).join('') + moreRow(4, r.items.length, Math.min(r.total, 500))
        : `<tr><td colspan="4"><div class="empty">${r.collected_at ? 'No software matches.' : '<strong>Not reported yet</strong>The agent sends its list shortly after it starts. An older agent needs updating first.'}</div></td></tr>`;
    };
    const list = pagedList({ draw, size: 25, fetch: (limit) => get(`/api/endpoints/${encodeURIComponent(id)}/software?${new URLSearchParams({ q, limit })}`) });
    const fail = (e) => toast(e.message, 'error');
    const typed = debounce(() => list.reset().catch(fail));
    $('input', box).addEventListener('input', (e) => { q = e.target.value; typed(); });
    box.addEventListener('click', (e) => { if (e.target.closest('[data-more]')) list.more().catch(fail); });
    const stop = poller(list.load, 30000);
    return () => { stop(); typed.stop(); };
  }

  return { viewSoftware, viewSoftwareDetail, mountEndpointSoftware };
}
