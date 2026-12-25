// CVE views. app.js passes in its helpers, so the two modules don't import
// each other.
export function vulnViews({ $, esc, get, api, post, ago, fmtTime, plural, poller, toast, confirmModal, patchModal, expander }) {
  const SEVERITIES = [['critical', 'Critical', 'critical'], ['high', 'High', 'serious'], ['medium', 'Medium', 'warning'], ['low', 'Low', 'info'], ['negligible', 'Negligible', ''], ['unknown', 'Not rated', '']];
  const badge = (sev) => { const s = SEVERITIES.find(([k]) => k === sev) || ['', sev, '']; return `<span class="badge ${s[2]}">${esc(s[1])}</span>`; };
  const STATUS = { covered: 'Covered', ended: 'Only older CVEs', pending: 'Not downloaded yet', not_covered: 'Not covered', no_software: 'No software reported' };
  const cveHref = (id) => `#/cves/${encodeURIComponent(id)}`;
  const MAX = 500;
  const search = { q: '', severity: '', fixable: '', certainty: '', kernel: '', group: '', package: '' }; // kept while moving between pages
  const names = (list, n = 3) => esc(list.slice(0, n).join(', ')) + (list.length > n ? ` <span class="faint" title="${esc(list.join(', '))}">+${list.length - n}</span>` : '');
  const fix = (a) => (!a.fixed ? '<span class="faint">No fix yet</span>' : `<span class="mono">${esc(a.fixed)}</span>${a.pro ? '<div class="faint small">needs Ubuntu Pro</div>' : ''}`);
  const LIKELY = '<span class="badge" title="Not confirmed: another distribution\'s advisory lists this package version">Likely</span>';
  // The fix for a likely CVE is another distribution's, so it can't be installed as such.
  const fixFor = (a) => (a.likely ? `${a.fixed ? `<span class="mono">${esc(a.fixed)}</span>` : '<span class="faint">No fix yet</span>'}<div class="faint small">on ${esc(a.likely)}</div>` : fix(a));
  // Likely CVEs of the kernel, in one line. A search lists them anyway.
  const kernelLine = (k, where, searching) => `<strong>Linux kernel:</strong> ${plural(k.cves, 'likely CVE')} ${where}${searching ? '' : ` <button class="btn btn-sm btn-row" data-kernel type="button">${k.listed ? 'Hide' : 'Show'}</button>`}`;
  // CVEs by package. Clicking one lists its CVEs.
  const GROUP = '<th>Package</th><th>CVEs</th><th class="hide-sm">Severity</th>';
  const groupRow = (g, last = '') => `<tr><td class="wrap"><button class="btn btn-sm btn-row name" data-package="${esc(g.package)}" type="button">${esc(g.package)}</button></td><td class="num">${g.cves}${g.fixable ? `<div class="faint small">${g.fixable} can be fixed</div>` : ''}</td>
    <td class="wrap hide-sm">${SEVERITIES.filter(([k]) => g.counts[k]).map(([k]) => `<span class="nowrap">${badge(k)} ${g.counts[k]}</span>`).join(' &nbsp; ')}</td>${last}</tr>`;
  const packageLine = (q, cols) => (q.package ? `<tr><td colspan="${cols}">Package <strong>${esc(q.package)}</strong> <button class="btn btn-sm btn-row" data-package="" type="button">${q.group ? 'Back to packages' : 'Show all'}</button></td></tr>` : '');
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
    const skeleton = `<details class="cv-cover"><summary id="cv-cover-n"></summary><p class="muted small">CVEs come from each distribution's own advisories. An endpoint that isn't covered may well have vulnerabilities that aren't known here. If likely CVEs are turned on in <a href="#/settings">Settings</a>, those that another distribution lists for the same version of a package are shown and marked.</p>
      <div class="table-wrap"><table><thead><tr><th>System</th><th>CVEs</th><th class="right">Endpoints</th></tr></thead><tbody id="cv-cover"></tbody></table></div></details>
      <div class="toolbar"><input class="search" type="search" placeholder="CVE or package" id="cv-q" value="${esc(search.q)}" aria-label="Search CVEs">
        <select id="cv-sev" aria-label="Severity"></select>
        <select id="cv-sure" aria-label="Certainty" hidden>${[['', 'Confirmed and likely'], ['confirmed', 'Confirmed'], ['likely', 'Likely']].map(([k, name]) => `<option value="${k}" ${k === search.certainty ? 'selected' : ''}>${name}</option>`).join('')}</select>
        <label class="inline"><input type="checkbox" id="cv-fix" ${search.fixable ? 'checked' : ''}> Fix available</label>
        <label class="inline"><input type="checkbox" id="cv-group" ${search.group ? 'checked' : ''}> Group by package</label><span class="faint small" id="cv-n"></span></div>
      <div class="table-wrap"><table><thead><tr id="cv-head"></tr></thead><tbody id="cv-rows"></tbody></table></div>`;
    let last = null;
    const exp = expander(el, async (id) => (await get(`/api/vulnerabilities/${encodeURIComponent(id)}`)).affected.map((a) => ({
      text: `${a.likely ? 'Likely: ' : ''}${a.packages.join(', ')} ${a.version}, ${a.fixed ? `fixed in ${a.fixed}${a.pro ? ' (needs Ubuntu Pro)' : ''}` : 'no fix yet'}${a.likely ? ` on ${a.distribution}` : ''}`, endpoints: a.endpoints,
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
      $('#cv-n').textContent = r.groups ? `${plural(r.cves, 'CVE')} in ${plural(r.total, 'package')}` : plural(r.total, 'CVE');
      $('#cv-head').innerHTML = `${r.groups ? GROUP : '<th>CVE</th><th>Severity</th><th class="hide-sm">Packages</th>'}<th class="right">Endpoints</th>`;
      $('#cv-sure').hidden = !r.likely;
      if (!r.likely && search.certainty) { search.certainty = ''; $('#cv-sure').value = ''; l.reset(); } // turned off meanwhile
      const sum = (cs) => cs.reduce((n, c) => n + c.endpoints, 0);
      const all = sum(r.coverage), covered = sum(r.coverage.filter((c) => c.status === 'covered' || c.status === 'ended'));
      $('#cv-cover-n').innerHTML = covered < all ? `<strong>${all - covered} of ${plural(all, 'endpoint')} ${all - covered === 1 ? "isn't" : "aren't"} covered.</strong> ${r.likely ? 'Only likely CVEs are listed for them' : "Their vulnerabilities aren't known here"}` : `Coverage: ${plural(all, 'endpoint')}`;
      const old = sum(r.coverage.filter((c) => c.status === 'ended'));
      if (old) $('#cv-cover-n').innerHTML += `. <strong>${plural(old, 'endpoint')} ${old === 1 ? 'runs a release that gets' : 'run releases that get'} no new advisories</strong>`;
      const filtered = search.q || search.severity || search.fixable || search.certainty || search.package;
      const none = filtered ? 'No CVE matches.' : r.kernel.cves ? 'No other known CVEs.' : covered ? 'No known CVEs on the covered endpoints.' : '<strong>No endpoint is covered</strong>The coverage list above says why.';
      const rest = search.group || search.package;
      if (r.groups?.length) $('#cv-rows').innerHTML = r.groups.map((g) => groupRow(g, `<td class="right num">${g.endpoints + g.likely}${g.likely ? `<div class="faint small">${g.endpoints ? `${g.likely} likely` : 'likely'}</div>` : ''}</td>`)).join('') + more(4, r.groups.length, r.total);
      else $('#cv-rows').innerHTML = packageLine(search, 4) + (r.kernel.cves && !rest ? `<tr><td colspan="4">${kernelLine(r.kernel, `on ${plural(r.kernel.endpoints, 'endpoint')}`, search.q)}</td></tr>` : '') + (r.items.length ? r.items.map((c) => `<tr><td><a class="name nowrap" href="${cveHref(c.id)}">${esc(c.id)}</a>${c.summary ? `<div class="faint small clip" title="${esc(c.summary)}">${esc(c.summary)}</div>` : ''}</td>
        <td>${badge(c.severity)}${c.endpoints ? '' : ` ${LIKELY}`}</td><td class="wrap hide-sm">${names(c.packages, 2)}${c.fixable || !c.endpoints ? '' : '<div class="faint small">no fix yet</div>'}</td><td class="right">${exp.button(c.id, c.endpoints + c.likely, c.id)}${c.endpoints && c.likely ? `<div class="faint small">${c.likely} likely</div>` : ''}</td></tr>${exp.row(c.id, 4)}`).join('') + more(4, r.items.length, r.total)
        : `<tr><td colspan="4"><div class="empty">${none}</div></td></tr>`);
      $('#cv-cover').innerHTML = r.coverage.map((c) => `<tr><td>${esc(c.label)}</td><td class="wrap">${c.status === 'covered' ? 'Covered' : `<strong>${esc(STATUS[c.status] || c.status)}</strong>`}${c.reason ? `<div class="faint small">${esc(c.reason)}</div>` : ''}</td><td class="right num">${c.endpoints}</td></tr>`).join('')
        || '<tr><td colspan="3"><div class="empty">No endpoints have enrolled yet.</div></td></tr>';
    };
    const l = list((limit) => get(`/api/vulnerabilities?${new URLSearchParams({ ...search, limit })}`), draw, 100);
    el.addEventListener('input', (e) => {
      if (e.target.id === 'cv-q') { search.q = e.target.value; l.typed(); }
      if (e.target.id === 'cv-sev') { search.severity = e.target.value; l.reset(); }
      if (e.target.id === 'cv-sure') { search.certainty = e.target.value; l.reset(); }
      if (e.target.id === 'cv-group') { search.group = e.target.checked ? '1' : ''; search.package = ''; l.reset(); }
      if (e.target.id === 'cv-fix') { search.fixable = e.target.checked ? '1' : ''; l.reset(); }
    });
    el.addEventListener('click', (e) => {
      if (e.target.closest('[data-more]')) l.more();
      if (e.target.closest('[data-kernel]')) { search.kernel = search.kernel ? '' : '1'; l.reset(); }
      const p = e.target.closest('[data-package]');
      if (p) { search.package = p.dataset.package; l.reset(); }
    });
    const stop = poller(async () => {
      await l.load();
      if (last?.ready) await exp.refresh(last.items.map((c) => c.id));
    }, 15000);
    return () => { stop(); l.stop(); };
  }

  function viewCVE(el, id) {
    el.innerHTML = `<div class="band"><div class="crumb"><a href="#/software/cves">CVEs</a></div><div class="page-head"><h1>${esc(id)}</h1><span id="cd-sev"></span><span class="sub" id="cd-sub"></span><span class="spacer"></span>
      <button class="btn btn-primary" id="cd-fix" type="button" hidden>Deploy fix…</button></div></div>
      <div class="body" id="cd-body"><div class="muted">Loading…</div></div>`;
    let plan;
    $('#cd-fix').addEventListener('click', () => patchModal({
      title: `Deploy fix for ${id}`, name: `Fix ${id}`, target: plural(plan.endpoints.length, 'affected endpoint'), endpointIds: plan.endpoints, count: plan.endpoints.length,
      packages: plan.packages.map((p) => ({ id: p, label: p })),
    }));
    return poller(async () => {
      let d;
      try { d = await get(`/api/vulnerabilities/${encodeURIComponent(id)}`); } catch (e) {
        if (el.isConnected) { $('#cd-fix').hidden = true; $('#cd-sev').innerHTML = ''; $('#cd-body').innerHTML = `<div class="empty"><strong>${esc(e.message)}</strong><a href="#/software/cves">Back to CVEs</a></div>`; }
        throw e;
      }
      if (!el.isConnected) return;
      $('#cd-sev').innerHTML = badge(d.severity);
      $('#cd-sub').textContent = [d.endpoints || !d.likely ? `${plural(d.endpoints, 'endpoint')} affected` : '', d.likely ? `${plural(d.likely, 'endpoint')} likely affected` : ''].filter(Boolean).join(', ');
      plan = d.fix;
      $('#cd-fix').hidden = !plan.endpoints.length;
      const hosts = (a) => { const show = a.endpoints.slice(0, 20); return show.map((e) => `<a href="#/endpoints/${esc(e.id)}">${esc(e.hostname)}</a>`).join(', ') + (a.endpoints.length > show.length ? ` <span class="faint">and ${a.endpoints.length - show.length} more</span>` : ''); };
      $('#cd-body').innerHTML = `${d.summary ? `<p class="cd-summary">${esc(d.summary)}</p>` : ''}
        ${d.likely ? '<p class="muted small">Likely: there are no advisories for the endpoint\'s own distribution, but another one lists this CVE for the same version of the package. The endpoint\'s distribution may have fixed it without changing that version, so check its own security pages.</p>' : ''}
        <div class="table-wrap"><table><thead><tr><th>Installed</th><th>Fixed in</th><th>Endpoints</th><th class="hide-sm">Advisory</th></tr></thead><tbody>
        ${d.affected.map((a) => `<tr><td class="wrap">${names(a.packages)} <span class="mono">${esc(a.version)}</span>${a.likely ? ` ${LIKELY}` : ''}<div class="faint small">${esc([a.likely ? `Compared with ${a.distribution}` : a.distribution, a.module && `module ${a.module}`].filter(Boolean).join(', '))}</div></td><td class="wrap">${fixFor({ ...a, likely: a.likely && a.distribution })}</td>
          <td class="wrap">${hosts(a)}</td><td class="hide-sm">${badge(a.severity)}<div class="small"><a href="${esc(a.url)}" target="_blank" rel="noopener">${esc(a.advisory || 'Advisory')}</a></div></td></tr>`).join('')}
        </tbody></table></div>
        ${plan.left.length ? `<section><div class="card-head"><h2>${plan.endpoints.length ? 'Not fixed by deploying' : 'Nothing to deploy'}</h2></div>
        <div class="table-wrap"><table><thead><tr><th>Why</th><th>Endpoints</th></tr></thead><tbody>${plan.left.map((l) => `<tr><td class="wrap">${esc(l.reason)}</td><td class="wrap">${hosts(l)}</td></tr>`).join('')}</tbody></table></div></section>` : ''}
        <p class="muted small">Fixes are matched with the updates each endpoint found in its latest scan. A fixed kernel only takes effect after a restart, and the old one stays listed until it is removed. The endpoints' software lists can be a few hours behind.</p>`;
    }, 30000);
  }

  // The CVE panel on an endpoint's page. Returns its cleanup.
  function mountEndpointCVEs(box, id) {
    const q = { q: '', fixable: '', kernel: '', group: search.group, package: '' };
    box.innerHTML = `<div class="card-head"><h2>Known CVEs</h2><span class="spacer"></span><span class="cv-tools" data-tools hidden><label class="inline" data-fix><input type="checkbox"> Fix available</label> <label class="inline"><input type="checkbox" data-group ${q.group ? 'checked' : ''}> Group by package</label> <input type="search" placeholder="Filter CVEs…" aria-label="Filter CVEs"></span></div><div data-out><div class="muted">Loading…</div></div>`;
    const draw = (r) => {
      const out = $('[data-out]', box), likely = r.likely > 0 || !!r.kernel, listed = r.ready && (r.status === 'covered' || r.status === 'ended' || likely);
      $('h2', box).textContent = likely ? 'Likely CVEs' : 'Known CVEs';
      $('[data-tools]', box).hidden = !listed;
      $('[data-fix]', box).hidden = likely;
      if (!listed) {
        out.innerHTML = `<div class="empty">${!r.enabled ? OFF : !r.ready ? 'Installed packages are being compared with the advisories.' : `<strong>${esc(STATUS[r.status] || r.status)}</strong>${esc(r.reason)}${r.status === 'not_covered' ? (r.no_likely ? ' Its vulnerabilities are not known here.' : ' No likely CVEs were found by comparing its packages with other distributions either, which doesn\'t mean there are none.') : ''}`}</div>`;
        return;
      }
      const counts = SEVERITIES.filter(([k]) => r.counts[k]).map(([k]) => `${badge(k)} ${r.counts[k]}`).join(' &nbsp; ');
      const notes = [r.status === 'ended' || likely ? '' : r.reason, r.uncovered ? `${plural(r.uncovered, 'package')} from other sources ${r.uncovered === 1 ? "isn't" : "aren't"} covered.` : ''].filter(Boolean).join(' ');
      out.innerHTML = `${r.status === 'ended' ? `<div class="callout"><span><strong>${esc(r.reason)}</strong></span></div>` : ''}
        ${likely ? `<p><strong>Not covered.</strong> ${esc(r.reason)}</p><p class="muted small">These are likely, not confirmed: another distribution's advisories list them for the same version of a package. This one may have fixed some without changing the version, and there may be others.</p>` : ''}
        ${r.kernel ? `<p>${kernelLine(r.kernel, `in <span class="mono">${esc(r.kernel.versions.join(', '))}</span>, compared with ${esc(r.kernel.likely.join(', '))}`, q.q || q.group || q.package)}</p>` : ''}
        <p>${counts || (r.kernel ? 'No other likely CVEs.' : 'No known CVEs.')}</p><p class="muted small">${r.cves ? `${r.fixable} of ${r.cves} can be fixed by updating. ` : ''}${esc(notes)}</p>
        ${r.cves || r.likely || r.kernel?.listed ? `<div class="table-wrap"><table><thead><tr>${r.groups ? GROUP : '<th>CVE</th><th>Severity</th><th>Installed</th><th>Fixed in</th>'}</tr></thead><tbody>
        ${r.groups ? '' : packageLine(q, 4)}${r.groups?.length ? r.groups.map((g) => groupRow(g)).join('') + more(3, r.groups.length, r.total) : r.items.length ? r.items.map((v) => { const shown = v.affected.slice(0, 3); return shown.map((a, i) => `<tr>${i ? '<td></td><td></td>' : `<td><a class="name nowrap" href="${cveHref(v.id)}">${esc(v.id)}</a></td><td>${badge(v.severity)}</td>`}<td class="wrap">${names(a.packages)} <span class="mono">${esc(a.version)}</span>${i === 2 && v.affected.length > 3 ? `<div class="faint small">and ${v.affected.length - 3} more versions</div>` : ''}</td><td class="wrap">${fixFor(a)}</td></tr>`).join(''); }).join('') + more(4, r.items.length, r.total)
    : '<tr><td colspan="4"><div class="empty">No CVE matches.</div></td></tr>'}</tbody></table></div>` : ''}`;
    };
    const l = list((limit) => get(`/api/endpoints/${encodeURIComponent(id)}/vulnerabilities?${new URLSearchParams({ ...q, limit })}`), draw, 15);
    box.addEventListener('input', (e) => {
      if (e.target.type === 'search') { q.q = e.target.value; l.typed(); } else if (e.target.matches('[data-group]')) { q.group = search.group = e.target.checked ? '1' : ''; q.package = search.package = ''; l.reset(); } else { q.fixable = e.target.checked ? '1' : ''; l.reset(); }
    });
    box.addEventListener('click', (e) => {
      if (e.target.closest('[data-more]')) l.more();
      if (e.target.closest('[data-kernel]')) { q.kernel = q.kernel ? '' : '1'; l.reset(); }
      const p = e.target.closest('[data-package]');
      if (p) { q.package = p.dataset.package; l.reset(); }
    });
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
        <p class="muted">Fedora and Red Hat Enterprise Linux aren't covered, but can show likely CVEs. Windows isn't covered.</p>
        ${a.enabled ? `<div class="table-wrap"><table><thead><tr><th>Advisories</th><th class="right">Endpoints</th><th>State</th></tr></thead><tbody>
        ${used.map((s) => `<tr><td>${esc(s.label)}${s.releases.length ? ` <span class="faint">${esc(s.releases.join(', '))}</span>` : ''}</td><td class="right num">${s.endpoints}</td><td class="wrap">${state(s)}</td></tr>`).join('') || '<tr><td colspan="3"><div class="empty">No endpoint has reported software from a covered distribution yet.</div></td></tr>'}
        </tbody></table></div>
        <label class="radio-card" style="margin:12px 0"><input type="checkbox" data-likely ${a.likely ? 'checked' : ''}><div>Show likely CVEs<small>For endpoints without advisories, lists the CVEs that another distribution has for the same version of a package. Some will be wrong, so they are marked and counted separately.</small></div></label>` : ''}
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
    box.addEventListener('change', async (e) => {
      if (!e.target.matches('[data-likely]')) return;
      const input = e.target, on = input.checked;
      input.disabled = true;
      try { last = ''; draw(await api('PUT', '/api/settings/advisories', { likely: on })); } catch (err) { input.checked = !on; input.disabled = false; toast(err.message, 'error'); }
    });
    box.addEventListener('click', async (e) => {
      if (e.target.closest('[data-on]')) actions.on(e);
      if (e.target.closest('[data-refresh]')) actions.refresh(e);
      if (e.target.closest('[data-off]') && await confirmModal('Turn off CVE matching', 'The downloaded advisories are deleted. Turning it on again downloads them again.', 'Turn off', true)) actions.off(e);
    });
    return poller(async () => draw(await get('/api/settings/advisories')), 2000);
  }

  return { tabs, viewCVEs, viewCVE, mountEndpointCVEs, mountAdvisorySettings };
}
