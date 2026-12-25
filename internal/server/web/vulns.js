// CVE views. app.js passes in its helpers, so the two modules don't import
// each other.
export function vulnViews({ $, esc, get, api, post, ago, fmtTime, plural, poller, toast, confirmModal, expander }) {
  const SEVERITIES = [['critical', 'Critical', 'critical'], ['high', 'High', 'serious'], ['medium', 'Medium', 'warning'], ['low', 'Low', 'info'], ['negligible', 'Negligible', ''], ['unknown', 'Not rated', '']];
  const badge = (sev) => { const s = SEVERITIES.find(([k]) => k === sev) || ['', sev, '']; return `<span class="badge ${s[2]}">${esc(s[1])}</span>`; };
  const STATUS = { covered: 'Covered', ended: 'Only older CVEs', pending: 'Not downloaded yet', not_covered: 'Not covered', no_software: 'No software reported' };
  const cveHref = (id) => `#/cves/${encodeURIComponent(id)}`;
  const MAX = 500;
  const search = { q: '', severity: '', fixable: '' }; // kept while moving between pages
  const names = (list, n = 3) => esc(list.slice(0, n).join(', ')) + (list.length > n ? ` <span class="faint" title="${esc(list.join(', '))}">+${list.length - n}</span>` : '');
  const fix = (a) => (!a.fixed ? '<span class="faint">No fix yet</span>' : `<span class="mono">${esc(a.fixed)}</span>${a.pro ? '<div class="faint small">needs Ubuntu Pro</div>' : ''}`);
  const more = (cols, shown, total) => (total > shown ? `<tr><td colspan="${cols}" class="faint">Showing ${shown} of ${total}. ${shown < MAX ? '<button class="btn btn-sm btn-row" data-more type="button">Show more</button>' : 'Search to narrow it down.'}</td></tr>` : '');
  const tabs = (on) => `<div class="seg" role="group" aria-label="Software view">${[['#/software', 'Installed'], ['#/software/cves', 'CVEs']].map(([href, name]) => `<a href="${href}" class="${href === on ? 'on' : ''}" ${href === on ? 'aria-current="page"' : ''}>${name}</a>`).join('')}</div>`;
  const OFF = '<strong>CVE matching is turned off</strong>Ranium can compare installed packages with the security advisories of Ubuntu, Debian, Alpine, AlmaLinux and Rocky Linux. <a href="#/settings">Turn it on in Settings</a>.';

  // A filtered list that the server pages. Returns { load, reset, more, stop }.
  function list(fetch, draw, size) {
    let limit = size, seq = 0, timer;
    const load = async () => { const n = ++seq; const r = await fetch(limit); if (n === seq) draw(r); };
    const fail = (e) => toast(e.message, 'error');
    const reset = () => { limit = size; load().catch(fail); };
    return {
      load, reset,
      typed: () => { clearTimeout(timer); timer = setTimeout(reset, 200); },
      more: () => { limit = Math.min(limit + 100, MAX); load().catch(fail); },
      stop: () => { seq++; clearTimeout(timer); },
    };
  }

  function viewCVEs(el) {
    el.innerHTML = `<div class="band"><div class="page-head"><h1>Software</h1>${tabs('#/software/cves')}</div></div><div class="body" id="cv-body"><div class="muted">Loading…</div></div>`;
    const skeleton = `<details class="cv-cover"><summary id="cv-cover-n"></summary><p class="muted small">CVEs come from each distribution's own advisories. An endpoint that isn't covered may well have vulnerabilities; they just aren't known here.</p>
      <div class="table-wrap"><table><thead><tr><th>System</th><th>CVEs</th><th class="right">Endpoints</th></tr></thead><tbody id="cv-cover"></tbody></table></div></details>
      <div class="toolbar"><input class="search" type="search" placeholder="CVE or package" id="cv-q" value="${esc(search.q)}" aria-label="Search CVEs">
        <select id="cv-sev" aria-label="Severity"></select>
        <label class="inline"><input type="checkbox" id="cv-fix" ${search.fixable ? 'checked' : ''}> Fix available</label><span class="faint small" id="cv-n"></span></div>
      <div class="table-wrap"><table><thead><tr><th>CVE</th><th>Severity</th><th class="hide-sm">Packages</th><th class="right">Endpoints</th></tr></thead><tbody id="cv-rows"></tbody></table></div>`;
    let last = null;
    const exp = expander(el, async (id) => (await get(`/api/vulnerabilities/${encodeURIComponent(id)}`)).affected.map((a) => ({
      text: `${a.packages.join(', ')} ${a.version}, ${a.fixed ? `fixed in ${a.fixed}${a.pro ? ' (needs Ubuntu Pro)' : ''}` : 'no fix yet'}`, endpoints: a.endpoints,
    })), () => draw(last));
    const draw = (r) => {
      if (!el.isConnected) return;
      last = r;
      if (!r.ready) {
        $('#cv-body').innerHTML = `<div class="empty">${r.enabled ? '<strong>Working on it</strong>Installed packages are being compared with the advisories.' : OFF}</div>`;
        return;
      }
      if (!$('#cv-rows')) $('#cv-body').innerHTML = skeleton;
      const options = `<option value="">All severities</option>${SEVERITIES.map(([k, name]) => `<option value="${k}" ${k === search.severity ? 'selected' : ''}>${name} (${r.counts[k]})</option>`).join('')}`;
      if ($('#cv-sev').dataset.html !== options) { $('#cv-sev').innerHTML = options; $('#cv-sev').dataset.html = options; }
      $('#cv-n').textContent = plural(r.total, 'CVE');
      const sum = (cs) => cs.reduce((n, c) => n + c.endpoints, 0);
      const all = sum(r.coverage), covered = sum(r.coverage.filter((c) => c.status === 'covered' || c.status === 'ended'));
      $('#cv-cover-n').innerHTML = covered < all ? `<strong>${all - covered} of ${plural(all, 'endpoint')} ${all - covered === 1 ? "isn't" : "aren't"} covered.</strong> Their vulnerabilities aren't known here` : `Coverage: ${plural(all, 'endpoint')}`;
      const old = sum(r.coverage.filter((c) => c.status === 'ended'));
      if (old) $('#cv-cover-n').innerHTML += `. <strong>${plural(old, 'endpoint')} ${old === 1 ? 'runs a release that gets' : 'run releases that get'} no new advisories</strong>`;
      const filtered = search.q || search.severity || search.fixable;
      const none = filtered ? 'No CVE matches.' : covered ? 'No known CVEs on the covered endpoints.' : '<strong>No endpoint is covered</strong>The coverage list above says why.';
      $('#cv-rows').innerHTML = r.items.length ? r.items.map((c) => `<tr><td><a class="name nowrap" href="${cveHref(c.id)}">${esc(c.id)}</a>${c.summary ? `<div class="faint small clip" title="${esc(c.summary)}">${esc(c.summary)}</div>` : ''}</td>
        <td>${badge(c.severity)}</td><td class="wrap hide-sm">${names(c.packages, 2)}${c.fixable ? '' : '<div class="faint small">no fix yet</div>'}</td><td class="right">${exp.button(c.id, c.endpoints, c.id)}</td></tr>${exp.row(c.id, 4)}`).join('') + more(4, r.items.length, r.total)
        : `<tr><td colspan="4"><div class="empty">${none}</div></td></tr>`;
      $('#cv-cover').innerHTML = r.coverage.map((c) => `<tr><td>${esc(c.label)}</td><td class="wrap">${c.status === 'covered' ? 'Covered' : `<strong>${esc(STATUS[c.status] || c.status)}</strong>`}${c.reason ? `<div class="faint small">${esc(c.reason)}</div>` : ''}</td><td class="right num">${c.endpoints}</td></tr>`).join('')
        || '<tr><td colspan="3"><div class="empty">No endpoints have enrolled yet.</div></td></tr>';
    };
    const l = list((limit) => get(`/api/vulnerabilities?${new URLSearchParams({ ...search, limit })}`), draw, 100);
    el.addEventListener('input', (e) => {
      if (e.target.id === 'cv-q') { search.q = e.target.value; l.typed(); }
      if (e.target.id === 'cv-sev') { search.severity = e.target.value; l.reset(); }
      if (e.target.id === 'cv-fix') { search.fixable = e.target.checked ? '1' : ''; l.reset(); }
    });
    el.addEventListener('click', (e) => { if (e.target.closest('[data-more]')) l.more(); });
    const stop = poller(async () => {
      await l.load();
      if (last?.ready) await exp.refresh(last.items.map((c) => c.id));
    }, 15000);
    return () => { stop(); l.stop(); };
  }

  function viewCVE(el, id) {
    el.innerHTML = `<div class="band"><div class="crumb"><a href="#/software/cves">CVEs</a></div><div class="page-head"><h1>${esc(id)}</h1><span id="cd-sev"></span><span class="sub" id="cd-sub"></span></div></div>
      <div class="body" id="cd-body"><div class="muted">Loading…</div></div>`;
    return poller(async () => {
      let d;
      try { d = await get(`/api/vulnerabilities/${encodeURIComponent(id)}`); } catch (e) {
        if (el.isConnected) { $('#cd-sev').innerHTML = ''; $('#cd-body').innerHTML = `<div class="empty"><strong>${esc(e.message)}</strong><a href="#/software/cves">Back to CVEs</a></div>`; }
        throw e;
      }
      if (!el.isConnected) return;
      $('#cd-sev').innerHTML = badge(d.severity);
      $('#cd-sub').textContent = plural(d.endpoints, 'endpoint') + ' affected';
      const hosts = (a) => { const show = a.endpoints.slice(0, 20); return show.map((e) => `<a href="#/endpoints/${esc(e.id)}">${esc(e.hostname)}</a>`).join(', ') + (a.endpoints.length > show.length ? ` <span class="faint">and ${a.endpoints.length - show.length} more</span>` : ''); };
      $('#cd-body').innerHTML = `${d.summary ? `<p class="cd-summary">${esc(d.summary)}</p>` : ''}
        <div class="table-wrap"><table><thead><tr><th>Installed</th><th>Fixed in</th><th>Endpoints</th><th class="hide-sm">Advisory</th></tr></thead><tbody>
        ${d.affected.map((a) => `<tr><td class="wrap">${names(a.packages)} <span class="mono">${esc(a.version)}</span><div class="faint small">${esc([a.distribution, a.module && `module ${a.module}`].filter(Boolean).join(', '))}</div></td><td class="wrap">${fix(a)}</td>
          <td class="wrap">${hosts(a)}</td><td class="hide-sm">${badge(a.severity)}<div class="small"><a href="${esc(a.url)}" target="_blank" rel="noopener">${esc(a.advisory || 'Advisory')}</a></div></td></tr>`).join('')}
        </tbody></table></div>
        <p class="muted small">Install fixes from <a href="#/patches">Patching</a>. A fixed kernel only takes effect after a restart, and the old one stays listed until it is removed. The endpoints' software lists can be a few hours behind.</p>`;
    }, 30000);
  }

  // The CVE panel on an endpoint's page. Returns its cleanup.
  function mountEndpointCVEs(box, id) {
    const q = { q: '', fixable: '' };
    box.innerHTML = `<div class="card-head"><h2>Known CVEs</h2><span class="spacer"></span><span class="cv-tools" data-tools hidden><label class="inline"><input type="checkbox"> Fix available</label> <input type="search" placeholder="Filter CVEs…" aria-label="Filter CVEs"></span></div><div data-out><div class="muted">Loading…</div></div>`;
    const draw = (r) => {
      const out = $('[data-out]', box), listed = r.ready && (r.status === 'covered' || r.status === 'ended');
      $('[data-tools]', box).hidden = !listed;
      if (!listed) {
        out.innerHTML = `<div class="empty">${!r.enabled ? OFF : !r.ready ? 'Installed packages are being compared with the advisories.' : `<strong>${esc(STATUS[r.status] || r.status)}</strong>${esc(r.reason)}${r.status === 'not_covered' ? ' Its vulnerabilities are not known here.' : ''}`}</div>`;
        return;
      }
      const counts = SEVERITIES.filter(([k]) => r.counts[k]).map(([k]) => `${badge(k)} ${r.counts[k]}`).join(' &nbsp; ');
      const notes = [r.status === 'ended' ? '' : r.reason, r.uncovered ? `${plural(r.uncovered, 'package')} from other sources ${r.uncovered === 1 ? "isn't" : "aren't"} covered.` : ''].filter(Boolean).join(' ');
      out.innerHTML = `${r.status === 'ended' ? `<div class="callout"><span><strong>${esc(r.reason)}</strong></span></div>` : ''}
        <p>${counts || 'No known CVEs.'}</p><p class="muted small">${r.cves ? `${r.fixable} of ${r.cves} can be fixed by updating. ` : ''}${esc(notes)}</p>
        ${r.cves ? `<div class="table-wrap"><table><thead><tr><th>CVE</th><th>Severity</th><th>Installed</th><th>Fixed in</th></tr></thead><tbody>
        ${r.items.length ? r.items.map((v) => { const shown = v.affected.slice(0, 3); return shown.map((a, i) => `<tr>${i ? '<td></td><td></td>' : `<td><a class="name nowrap" href="${cveHref(v.id)}">${esc(v.id)}</a></td><td>${badge(v.severity)}</td>`}<td class="wrap">${names(a.packages)} <span class="mono">${esc(a.version)}</span>${i === 2 && v.affected.length > 3 ? `<div class="faint small">and ${v.affected.length - 3} more versions</div>` : ''}</td><td class="wrap">${fix(a)}</td></tr>`).join(''); }).join('') + more(4, r.items.length, r.total)
    : '<tr><td colspan="4"><div class="empty">No CVE matches.</div></td></tr>'}</tbody></table></div>` : ''}`;
    };
    const l = list((limit) => get(`/api/endpoints/${encodeURIComponent(id)}/vulnerabilities?${new URLSearchParams({ ...q, limit })}`), draw, 15);
    box.addEventListener('input', (e) => {
      if (e.target.type === 'search') { q.q = e.target.value; l.typed(); } else { q.fixable = e.target.checked ? '1' : ''; l.reset(); }
    });
    box.addEventListener('click', (e) => { if (e.target.closest('[data-more]')) l.more(); });
    const stop = poller(l.load, 30000);
    return () => { stop(); l.stop(); };
  }

  const mb = (n) => (n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : `${Math.max(1, Math.round(n / 1e6))} MB`);

  // The settings section. Returns its cleanup.
  function mountAdvisorySettings(box) {
    let last = '';
    const draw = (a) => {
      const html = JSON.stringify(a);
      if (html === last || !box.isConnected) return; // keep focus while polling
      last = html;
      const p = a.progress, used = a.sources.filter((s) => s.endpoints || s.checked_at);
      const state = (s) => {
        if (p && p.label === s.label) return p.total ? `Downloading, ${mb(p.done)} of ${mb(p.total)}` : 'Checking…';
        const bits = [];
        if (s.refreshed_at) bits.push(`<span title="${esc(fmtTime(s.refreshed_at))}">Refreshed ${esc(ago(s.refreshed_at))}</span>, <span title="${esc(fmtTime(s.data_date))}">data from ${esc(ago(s.data_date))}</span>`);
        else if (!s.error) bits.push(s.endpoints ? 'Waiting to download' : '');
        if (s.error) bits.push(`<div class="form-error">Failed ${esc(ago(s.checked_at))}: ${esc(s.error)}. Tried again every hour.</div>`);
        return bits.join('');
      };
      const host = (() => { try { return new URL(a.url).host; } catch { return a.url; } })();
      box.innerHTML = `
        ${a.enabled ? '' : '<p><strong>Off.</strong> Nothing is downloaded.</p>'}
        <p class="muted">When this is on, the server downloads the security advisories of the distributions your endpoints run, and checks once a day for changes. They come from <a href="https://osv.dev" target="_blank" rel="noopener">OSV.dev</a>, Google's collection of public vulnerability data, at <code>${esc(host)}</code>.</p>
        <p class="muted">The first download is about 1 GB for Ubuntu, 100 MB for Debian, and 10 MB each for Alpine, AlmaLinux and Rocky Linux. After that only what changed is downloaded. Packages are compared on this server, and your software list is never sent anywhere. The download does show which of these distributions you use.</p>
        <p class="muted">Windows, Fedora and Red Hat Enterprise Linux aren't covered.</p>
        ${a.enabled ? `<div class="table-wrap"><table><thead><tr><th>Advisories</th><th class="right">Endpoints</th><th>State</th></tr></thead><tbody>
        ${used.map((s) => `<tr><td>${esc(s.label)}${s.releases.length ? ` <span class="faint">${esc(s.releases.join(', '))}</span>` : ''}</td><td class="right num">${s.endpoints}</td><td class="wrap">${state(s)}</td></tr>`).join('') || '<tr><td colspan="3"><div class="empty">No endpoint has reported software from a covered distribution yet.</div></td></tr>'}
        </tbody></table></div>` : ''}
        <div class="form-error" data-err></div>
        <div class="toolbar" style="margin:0">${a.enabled ? `<button class="btn" data-refresh type="button" ${p ? 'disabled' : ''}>Check now</button><button class="btn btn-danger" data-off type="button">Turn off…</button><span class="faint small">Uses ${mb(a.stored)} on disk</span>` : '<button class="btn btn-primary" data-on type="button">Turn on</button>'}</div>`;
    };
    const act = (fn) => async (e) => {
      const btn = e.target;
      btn.disabled = true;
      try { last = ''; draw(await fn()); } catch (err) { const el = $('[data-err]', box); if (el) el.textContent = err.message; btn.disabled = false; }
    };
    const actions = {
      on: act(() => api('PUT', '/api/settings/advisories', { enabled: true })),
      off: act(() => api('PUT', '/api/settings/advisories', { enabled: false })),
      refresh: act(() => post('/api/settings/advisories/refresh')),
    };
    box.addEventListener('click', async (e) => {
      if (e.target.closest('[data-on]')) actions.on(e);
      if (e.target.closest('[data-refresh]')) actions.refresh(e);
      if (e.target.closest('[data-off]') && await confirmModal('Turn off CVE matching', 'The downloaded advisories are deleted. Turning it on again downloads them again.', 'Turn off', true)) actions.off(e);
    });
    return poller(async () => draw(await get('/api/settings/advisories')), 2000);
  }

  return { tabs, viewCVEs, viewCVE, mountEndpointCVEs, mountAdvisorySettings };
}
