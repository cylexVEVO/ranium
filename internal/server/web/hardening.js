// Configuration check views. app.js passes in its helpers, so the two modules
// don't import each other.
export function hardeningViews({ $, esc, get, post, ago, fmtTime, plural, poller, toast, modal, createAction }) {
  const SEVERITIES = { critical: ['Critical', 'critical'], high: ['High', 'serious'], medium: ['Medium', 'warning'], low: ['Low', 'info'] };
  const badge = (sev) => { const [name, cls] = SEVERITIES[sev] || [sev, '']; return `<span class="badge ${cls}">${esc(name)}</span>`; };
  const STATUS = { fail: 'Problem', unknown: "Couldn't check", accepted: 'Accepted', pass: 'OK', na: 'Not applicable' };
  const checkHref = (id) => `#/hardening/${encodeURIComponent(id)}`;
  const OLD = 'Agents check the configuration shortly after they start and every hour. Agents from before this feature need updating first.';

  const evidence = (r) => {
    const items = r.evidence || [];
    return `${items.length ? `<ul class="evidence">${items.map((e) => `<li>${esc(e)}</li>`).join('')}${r.more ? `<li class="faint">and ${r.more} more</li>` : ''}</ul>` : ''}${r.detail ? `<div class="faint small">${esc(r.detail)}</div>` : ''}`;
  };
  const acceptedText = (a) => `Accepted${a.all ? ' for all endpoints' : ''} by ${a.created_by}, ${ago(a.created_at)}${a.note ? `: ${a.note}` : ''}`;
  const advice = (c) => `<div class="advice"><div><h3>Why it matters</h3><p>${esc(c.why)}</p></div><div><h3>How to fix it</h3><p>${esc(c.fix)}</p></div></div>`;

  // Asks for a reason and accepts a finding. endpoint is {id, hostname}, or
  // missing for all endpoints.
  function acceptModal(check, endpoint, result, done) {
    modal({
      title: endpoint ? `Accept on ${endpoint.hostname}` : 'Accept on all endpoints',
      body: `<p style="margin:0"><strong>${esc(check.problem)}</strong></p>${endpoint ? evidence({ evidence: result.evidence, more: result.more }) : ''}
        <p class="muted" style="margin:0">${endpoint ? 'The finding is no longer counted as a problem. It comes back if something else turns up in this check.'
    : 'This check is no longer counted as a problem on any endpoint, whatever it finds, including on endpoints added later.'}</p>
        <label>Reason<input name="note" maxlength="200" placeholder="Optional, e.g. only reachable over the VPN" autocomplete="off"></label><div class="form-error"></div>`,
      foot: '<button class="btn" data-close type="button">Cancel</button><button class="btn btn-primary" data-ok type="button">Accept</button>',
      onMount: (el, close) => {
        const note = $('[name=note]', el), btn = $('[data-ok]', el);
        const save = async () => {
          btn.disabled = true;
          try {
            await post(`/api/hardening/${encodeURIComponent(check.id)}/accept`, { endpoint_id: endpoint?.id || '', note: note.value, evidence: endpoint ? result.evidence || [] : [] });
            close();
            done();
          } catch (e) { $('.form-error', el).textContent = e.message; btn.disabled = false; }
        };
        btn.addEventListener('click', save);
        note.addEventListener('keydown', (e) => { if (e.key === 'Enter') save(); });
        note.focus();
      },
    });
  }
  async function unaccept(checkId, endpointId, done) {
    try { await post(`/api/hardening/${encodeURIComponent(checkId)}/unaccept`, { endpoint_id: endpointId }); done(); } catch (e) { toast(e.message, 'error'); }
  }
  // Redraws only on changes, to keep focus and opened rows while polling.
  const redraw = (box, html) => { if (box && box.dataset.html !== html) { box.innerHTML = html; box.dataset.html = html; } };

  function viewHardening(el) {
    el.innerHTML = `<div class="band"><div class="page-head"><h1>Hardening</h1><span class="sub" id="hd-sub"></span><span class="spacer"></span>
      <button class="btn" data-check-now type="button">Check all endpoints</button></div></div><div class="body" id="hd-body"><div class="muted">Loading…</div></div>`;
    const table = (rows, counted) => `<div class="table-wrap"><table><thead><tr><th>Check</th><th>Severity</th><th class="hide-sm">Area</th><th class="right">${counted}</th></tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
    const row = (c, name, n) => {
      const notes = [c.counts.accepted && `accepted on ${c.counts.accepted}`, c.counts.unknown && `couldn't check ${c.counts.unknown}`].filter(Boolean).join(', ');
      return `<tr class="clickable" data-href="${checkHref(c.id)}"><td class="wrap"><a class="name" href="${checkHref(c.id)}">${esc(name)}</a>${notes ? `<div class="faint small">${esc(notes)}</div>` : ''}</td>
        <td>${c.counts.fail ? badge(c.severity) : `<span class="faint">${esc(SEVERITIES[c.severity][0])}</span>`}</td><td class="muted hide-sm">${esc(c.area)}</td><td class="right num">${n}</td></tr>`;
    };
    const load = async () => {
      const r = await get('/api/hardening');
      if (!el.isConnected) return;
      $('#hd-sub').textContent = r.reporting ? `${r.affected ? `Problems on ${r.affected}` : 'No problems found on any'} of ${plural(r.reporting, 'checked endpoint')}` : '';
      const open = r.checks.filter((c) => c.counts.fail), rest = r.checks.filter((c) => !c.counts.fail);
      const silent = r.endpoints - r.reporting;
      redraw($('#hd-body'), !r.reporting ? `<div class="empty"><strong>Nothing checked yet</strong>${OLD}</div>` : `
        ${silent > 0 ? `<p class="muted" style="margin-top:0">${plural(silent, 'endpoint')} ${silent === 1 ? "hasn't" : "haven't"} been checked yet.${r.outdated ? ` ${plural(r.outdated, 'agent')} ${r.outdated === 1 ? 'is' : 'are'} too old for it: <a href="#/endpoints">update ${r.outdated === 1 ? 'it' : 'them'}</a>.` : ''}</p>` : ''}
        <section><h2>Problems</h2>${open.length ? table(open.map((c) => row(c, c.problem, c.counts.fail)), 'Endpoints') : '<div class="empty"><strong class="good-text">No open problems</strong>Accepted findings and checks that couldn\'t run are listed below.</div>'}</section>
        ${rest.length ? `<section><h2>No open problems</h2>${table(rest.map((c) => row(c, c.name, c.counts.pass || 0)), 'Passed on')}</section>` : ''}`);
    };
    $('[data-check-now]', el).addEventListener('click', () => createAction({ kind: 'hardening', filter: {} }));
    return poller(load, 10000);
  }

  function viewCheck(el, idPart) {
    const id = decodeURIComponent(idPart);
    let d = null;
    el.innerHTML = `<div class="band"><div class="crumb"><a href="#/hardening">Hardening</a></div><div class="page-head"><h1 id="hc-name">&nbsp;</h1><span id="hc-sev"></span></div></div><div class="body" id="hc-body"><div class="muted">Loading…</div></div>`;
    const load = async () => {
      try { d = await get(`/api/hardening/${encodeURIComponent(id)}`); } catch (e) {
        if (el.isConnected && !d) $('#hc-body').innerHTML = `<div class="empty"><strong>${esc(e.message)}</strong><a href="#/hardening">Back to hardening</a></div>`;
        throw e;
      }
      if (!el.isConnected) return;
      const c = d.check, n = d.endpoints.filter((e) => e.result.status === 'fail').length;
      $('#hc-name').textContent = c.name;
      $('#hc-sev').innerHTML = badge(c.severity);
      redraw($('#hc-body'), `<p class="cd-summary"><strong>${n ? `${esc(c.problem)} on ${plural(n, 'endpoint')}.` : 'No open problems.'}</strong></p>${advice(c)}
        ${d.accepted ? `<div class="toolbar"><span class="muted">${esc(acceptedText(d.accepted))}</span><button class="btn btn-sm" data-unaccept="" type="button">Undo</button></div>` : ''}
        <section><div class="card-head"><h2>Endpoints</h2><span class="spacer"></span>${n && !d.accepted ? '<button class="btn btn-sm" data-accept="" type="button">Accept on all endpoints…</button>' : ''}</div>
        <div class="table-wrap"><table><thead><tr><th>Endpoint</th><th>Result</th><th class="hide-sm">Checked</th><th></th></tr></thead><tbody>
        ${d.endpoints.map((e) => { const r = e.result; return `<tr><td><a class="name" href="#/endpoints/${esc(e.endpoint.id)}">${esc(e.endpoint.hostname)}</a>${e.online ? '' : '<div class="faint small">Offline</div>'}</td>
          <td class="wrap">${r.status === 'fail' ? `<span title="${esc(fmtTime(r.since))}">Problem, first seen ${esc(ago(r.since))}</span>` : `<span class="muted">${esc(STATUS[r.status])}</span>`}${evidence(r)}${r.accepted && !r.accepted.all ? `<div class="faint small">${esc(acceptedText(r.accepted))}</div>` : ''}</td>
          <td class="faint nowrap hide-sm" title="${esc(fmtTime(e.checked_at))}">${esc(ago(e.checked_at))}</td>
          <td class="right">${r.status === 'fail' ? `<button class="btn btn-sm btn-row" data-accept="${esc(e.endpoint.id)}" type="button">Accept…</button>` : r.accepted && !r.accepted.all ? `<button class="btn btn-sm btn-row" data-unaccept="${esc(e.endpoint.id)}" type="button">Undo</button>` : ''}</td></tr>`; }).join('')
          || '<tr><td colspan="4"><div class="empty">No endpoint has run this check yet.</div></td></tr>'}
        </tbody></table></div></section>`);
    };
    const reload = () => load().catch((e) => toast(e.message, 'error'));
    el.addEventListener('click', (ev) => {
      const a = ev.target.closest('[data-accept]'), u = ev.target.closest('[data-unaccept]');
      if (a) {
        const e = d.endpoints.find((x) => x.endpoint.id === a.dataset.accept);
        acceptModal(d.check, e?.endpoint, e?.result, reload);
      }
      if (u) unaccept(id, u.dataset.unaccept, reload);
    });
    return poller(load, 10000);
  }

  // The panel on an endpoint's page. Returns its cleanup.
  function mountEndpointHardening(box, id, hostname) {
    let all = false, r = null;
    box.innerHTML = '<div class="card-head"><h2 data-title>Hardening</h2><span class="faint small" data-when></span><span class="spacer"></span><button class="btn btn-sm" data-check-now type="button">Check now</button></div><div data-out><div class="muted">Loading…</div></div>';
    const draw = () => {
      if (!box.isConnected) return;
      const by = (s) => r.items.filter((c) => c.result.status === s);
      const fail = by('fail'), shown = all ? [...fail, ...by('unknown'), ...by('accepted'), ...by('pass'), ...by('na')] : fail;
      $('[data-title]', box).textContent = fail.length ? `Hardening (${plural(fail.length, 'problem')})` : 'Hardening';
      $('[data-when]', box).textContent = r.checked_at ? `checked ${ago(r.checked_at)}` : '';
      $('[data-when]', box).title = r.checked_at ? fmtTime(r.checked_at) : '';
      const others = [['pass', 'OK'], ['accepted', 'accepted'], ['unknown', "couldn't be checked"], ['na', 'not applicable']].filter(([s]) => by(s).length).map(([s, t]) => `${by(s).length} ${t}`).join(', ');
      redraw($('[data-out]', box), !r.checked_at ? `<div class="empty"><strong>Not checked yet</strong>${OLD}</div>` : `
        ${shown.length ? `<div class="table-wrap"><table><thead><tr><th>Check</th><th>Severity</th><th>${all ? 'Result' : 'Found'}</th><th></th></tr></thead><tbody>
        ${shown.map((c) => { const s = c.result.status; return `<tr><td class="wrap"><a class="name" href="${checkHref(c.id)}">${esc(s === 'fail' ? c.problem : c.name)}</a></td><td>${s === 'fail' ? badge(c.severity) : `<span class="faint">${esc(SEVERITIES[c.severity][0])}</span>`}</td>
          <td class="wrap">${s === 'fail' ? '' : `<span class="muted">${esc(STATUS[s])}</span>`}${evidence(c.result)}${c.result.accepted ? `<div class="faint small">${esc(acceptedText(c.result.accepted))}</div>` : ''}</td>
          <td class="right">${s === 'fail' ? `<button class="btn btn-sm btn-row" data-accept="${esc(c.id)}" type="button">Accept…</button>` : s === 'accepted' && !c.result.accepted.all ? `<button class="btn btn-sm btn-row" data-unaccept="${esc(c.id)}" type="button">Undo</button>` : ''}</td></tr>`; }).join('')}
        </tbody></table></div>` : '<p>No open problems.</p>'}
        <p class="muted small">${others ? `Other checks: ${esc(others)}. ` : ''}<button class="btn btn-sm btn-row" data-all type="button">${all ? 'Show problems only' : 'Show all checks'}</button></p>`);
    };
    const load = async () => { r = await get(`/api/endpoints/${encodeURIComponent(id)}/hardening`); draw(); };
    const reload = () => load().catch((e) => toast(e.message, 'error'));
    box.addEventListener('click', (ev) => {
      const a = ev.target.closest('[data-accept]'), u = ev.target.closest('[data-unaccept]');
      if (ev.target.closest('[data-check-now]')) createAction({ kind: 'hardening', endpoint_ids: [id] });
      if (ev.target.closest('[data-all]')) { all = !all; draw(); }
      if (a) { const c = r.items.find((x) => x.id === a.dataset.accept); acceptModal(c, { id, hostname: hostname() }, c.result, reload); }
      if (u) unaccept(u.dataset.unaccept, id, reload);
    });
    return poller(load, 10000);
  }

  return { viewHardening, viewCheck, mountEndpointHardening };
}
