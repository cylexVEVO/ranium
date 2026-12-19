// Ranium console — dependency-free SPA.
import { lineChart } from './chart.js';

// ---------------------------------------------------------------- utilities
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

class ApiError extends Error {}

async function api(method, path, body) {
  const opt = { method, headers: { 'X-Ranium': '1' }, credentials: 'same-origin' };
  if (body !== undefined) { opt.body = JSON.stringify(body); opt.headers['Content-Type'] = 'application/json'; }
  const res = await fetch(path, opt);
  if (res.status === 401 && path !== '/api/login') { showLogin(); throw new ApiError('Signed out'); }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(data.error || res.statusText);
  return data;
}
const get = (p) => api('GET', p);
const post = (p, b = {}) => api('POST', p, b);

function toast(msg, kind = '') {
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.textContent = msg;
  $('#toasts').append(el);
  setTimeout(() => el.remove(), kind === 'error' ? 7000 : 4000);
}

const fmtPct = (v) => (v == null ? '–' : `${Math.round(v)}%`);
function fmtBytes(n, digits = 1) {
  if (!n) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const i = Math.min(u.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  return `${(n / 1024 ** i).toFixed(i ? digits : 0)} ${u[i]}`;
}
const fmtRate = (n) => `${fmtBytes(n)}/s`;
function fmtDuration(sec) {
  if (!sec && sec !== 0) return '–';
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  return `${m}m`;
}
function ago(ts) {
  if (!ts) return 'never';
  const s = Math.round(Date.now() / 1000 - ts);
  if (s < 0) return `in ${fmtDuration(-s)}`;
  if (s < 10) return 'just now';
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}
const fmtTime = (ts) => (ts ? new Date(ts * 1000).toLocaleString() : '–');
const titleCase = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);

function osLabel(info = {}) {
  if (!info.platform) return 'Unknown';
  if (info.os === 'windows') return info.platform.replace(/^Microsoft /, '');
  return `${titleCase(info.platform)} ${info.platform_version || ''}`.trim();
}
const onlinePill = (e) => (e.online
  ? '<span class="pill"><span class="dot good"></span>Online</span>'
  : `<span class="pill faint" title="Last seen ${esc(fmtTime(e.last_seen))}"><span class="dot"></span>Offline</span>`);

function meter(v) {
  const cls = v >= 90 ? 'crit' : v >= 75 ? 'warn' : '';
  return `<div class="meter ${cls}"><div class="bar"><i style="width:${Math.min(100, Math.max(0, v || 0))}%"></i></div><span class="v">${fmtPct(v)}</span></div>`;
}
const maxDisk = (m) => Math.max(0, ...((m && m.disks) || []).map((d) => d.percent));

const SEV = { critical: ['critical', '▲'], important: ['serious', '▲'], moderate: ['warning', '●'], low: ['', '●'] };
function sevBadge(sev, security) {
  const [cls, ico] = SEV[sev] || ['', ''];
  const parts = [];
  if (sev && sev !== 'unspecified') parts.push(`<span class="badge ${cls}"><span class="ico">${ico}</span>${esc(titleCase(sev))}</span>`);
  if (security) parts.push('<span class="badge info">Security</span>');
  if (!parts.length) parts.push('<span class="faint">–</span>');
  return parts.join(' ');
}

const STATUS_ICO = { succeeded: '✓', failed: '✕', running: '<span class="spin">◠</span>', queued: '…', pending: '◷', cancelled: '–', expired: '⏱' };
const STATUS_LABEL = { pending: 'Waiting' }; // pending = held for a later rollout wave
const statusPill = (s) => `<span class="status ${esc(s)}"><span class="ico">${STATUS_ICO[s] || ''}</span>${esc(STATUS_LABEL[s] || titleCase(s))}</span>`;

function progressBar(counts = {}, total = 0) {
  if (!total) return '<div class="progress"></div>';
  const seg = (k) => (counts[k] ? `<i class="p-${k}" style="width:${(counts[k] / total) * 100}%" title="${counts[k]} ${k}"></i>` : '');
  return `<div class="progress">${seg('succeeded')}${seg('failed')}${seg('running')}${seg('queued')}${seg('pending')}</div>`;
}
function progressText(a) {
  const c = a.counts || {};
  const done = (c.succeeded || 0) + (c.failed || 0);
  const bits = [`${done}/${a.total} done`];
  if (c.failed) bits.push(`${c.failed} failed`);
  if (c.running) bits.push(`${c.running} running`);
  if (c.queued) bits.push(`${c.queued} queued`);
  if (c.pending) bits.push(`${c.pending} waiting`);
  if (c.expired) bits.push(`${c.expired} expired`);
  if (c.cancelled) bits.push(`${c.cancelled} cancelled`);
  return bits.join(' · ');
}
const KIND_LABEL = { patch: 'Patch', scan: 'Scan', reboot: 'Reboot', sensor: 'Question', update_agent: 'Agent update' };

function copyButton(text) {
  return `<button class="btn btn-sm" data-copy="${esc(text)}" type="button">Copy</button>`;
}
document.addEventListener('click', (ev) => {
  const b = ev.target.closest('[data-copy]');
  if (!b) return;
  navigator.clipboard.writeText(b.dataset.copy).then(() => toast('Copied to clipboard', 'ok'), () => toast('Copy failed', 'error'));
});

// ---------------------------------------------------------------- modal
function modal({ title, body, foot = '', wide = false, onMount }) {
  const root = $('#modal-root');
  root.innerHTML = `<div class="modal-backdrop"><div class="modal ${wide ? 'wide' : ''}" role="dialog" aria-modal="true">
    <div class="modal-head"><h2>${esc(title)}</h2><button class="btn btn-ghost btn-sm" data-close type="button" aria-label="Close">✕</button></div>
    <div class="modal-body">${body}</div>${foot ? `<div class="modal-foot">${foot}</div>` : ''}</div></div>`;
  const el = $('.modal', root);
  let cleanup = null;
  const close = () => { if (cleanup) cleanup(); root.innerHTML = ''; document.removeEventListener('keydown', onKey); };
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  document.addEventListener('keydown', onKey);
  $('.modal-backdrop', root).addEventListener('mousedown', (e) => { if (e.target === e.currentTarget) close(); });
  $$('[data-close]', el).forEach((b) => b.addEventListener('click', close));
  if (onMount) cleanup = onMount(el, close) || null;
  return close;
}

function confirmModal(title, text, label = 'Confirm', danger = false) {
  return new Promise((resolve) => {
    let ok = false;
    const close = modal({
      title,
      body: `<p style="margin:0">${text}</p>`,
      foot: `<button class="btn" data-close type="button">Cancel</button><button class="btn ${danger ? 'btn-danger' : 'btn-primary'}" data-ok type="button">${esc(label)}</button>`,
      onMount: (el) => {
        $('[data-ok]', el).addEventListener('click', () => { ok = true; close(); });
        return () => resolve(ok);
      },
    });
  });
}

// Job output viewer — live-refreshes while the job runs.
function showJob(id) {
  modal({
    title: 'Job output', wide: true, body: '<div class="job-meta muted">Loading…</div><pre class="output"></pre>',
    onMount: (el) => {
      let timer;
      const load = async () => {
        try {
          const j = await get(`/api/jobs/${id}`);
          $('.job-meta', el).innerHTML = `${statusPill(j.status)} &nbsp; <strong>${esc(j.action_name)}</strong> on <a href="#/endpoints/${esc(j.endpoint_id)}">${esc(j.hostname)}</a>
            <span class="faint"> · started ${esc(fmtTime(j.started_at))}${j.finished_at ? ` · finished ${esc(fmtTime(j.finished_at))}` : ''}</span>`;
          const pre = $('pre', el);
          const atBottom = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 20;
          let text = j.output || (j.status === 'queued' ? 'Waiting for the endpoint to pick up this job…' : '(no output)');
          if (j.result && j.action_kind === 'sensor') text += `\n\nResult:\n${(j.result.rows || []).join('\n')}`;
          pre.textContent = text;
          if (atBottom) pre.scrollTop = pre.scrollHeight;
          if (j.status === 'queued' || j.status === 'running') timer = setTimeout(load, 2000);
        } catch (e) { $('.job-meta', el).textContent = e.message; }
      };
      load();
      return () => clearTimeout(timer);
    },
  });
}
document.addEventListener('click', (ev) => {
  const b = ev.target.closest('[data-job]');
  if (b) { ev.preventDefault(); ev.stopPropagation(); showJob(b.dataset.job); }
});

// Create-action flow shared by endpoints, endpoint detail and patching views.
async function createAction(req, { quiet = false } = {}) {
  try {
    const r = await post('/api/actions', req);
    if (!quiet) {
      const why = req.kind === 'update_agent' ? 'already up to date' : 'nothing to install';
      const extra = r.skipped ? ` (${r.skipped} endpoint(s) skipped: ${why})` : '';
      toast(`Action #${r.action.id} queued for ${r.action.total} endpoint(s)${extra}`, 'ok');
    }
    return r.action;
  } catch (e) { toast(e.message, 'error'); return null; }
}

function patchModal({ target, endpointIds, filter, packages, count }) {
  const selected = packages && packages.length;
  modal({
    title: selected ? 'Deploy selected updates' : 'Deploy patches',
    body: `
      <div class="muted">Target: <strong style="color:var(--text)">${esc(target)}</strong>${count != null ? ` <span class="faint">(${count} endpoint${count === 1 ? '' : 's'})</span>` : ''}</div>
      ${selected ? `<div><h3>Updates</h3><div class="chips">${packages.slice(0, 40).map((p) => `<span class="chip">${esc(p.label)}</span>`).join('')}${packages.length > 40 ? `<span class="chip">+${packages.length - 40} more</span>` : ''}</div></div>` : `
      <div><h3>What to install</h3><div class="radio-cards">
        <label class="radio-card"><input type="radio" name="mode" value="security" checked><div>Security updates only<small>Packages flagged by the vendor as security fixes (apt -security pocket, dnf advisories, Windows security/critical). Not available on Alpine.</small></div></label>
        <label class="radio-card"><input type="radio" name="mode" value="all"><div>All available updates<small>Upgrades every package that has a newer version / every applicable Windows update.</small></div></label>
      </div></div>`}
      <div class="grid g2">
        <label>Reboot<select name="reboot">
          <option value="never">Never reboot</option>
          <option value="if_required" selected>Reboot if required</option>
          <option value="always">Always reboot</option></select></label>
        <label>Start<input type="datetime-local" name="when"><span class="faint" style="font-weight:400">Leave empty to start now</span></label>
      </div>
      <label>Action name (optional)<input name="name" placeholder="e.g. December security rollup"></label>
      <div class="form-error"></div>`,
    foot: '<button class="btn" data-close type="button">Cancel</button><button class="btn btn-primary" data-go type="button">Deploy</button>',
    onMount: (el, close) => {
      $('[data-go]', el).addEventListener('click', async () => {
        const mode = selected ? 'selected' : $('input[name=mode]:checked', el).value;
        const when = $('input[name=when]', el).value;
        const a = await createAction({
          kind: 'patch', name: $('input[name=name]', el).value, endpoint_ids: endpointIds, filter,
          scheduled_at: when ? Math.floor(new Date(when).getTime() / 1000) : 0,
          params: { mode, reboot: $('select[name=reboot]', el).value, packages: selected ? packages.map((p) => p.id) : undefined },
        });
        if (a) { close(); location.hash = `#/actions/${a.id}`; }
      });
    },
  });
}

// Agent updates for several endpoints can roll out in waves: the server
// releases the next wave only when the previous one is back on the new build,
// and halts the rollout after too many failures.
function agentUpdateModal({ target, endpointIds, filter, count }) {
  const batch = Math.min(10, Math.max(1, Math.ceil(count / 10)));
  modal({
    title: 'Update agents',
    body: `
      <div class="muted">Target: <strong style="color:var(--text)">${esc(target)}</strong> <span class="faint">(${count} endpoint${count === 1 ? '' : 's'} to update)</span></div>
      <p class="muted" style="margin:0">Each agent downloads the build this server distributes, verifies its SHA-256 and that it starts, replaces itself and restarts. Endpoints already on that build are skipped.</p>
      <div><h3>How</h3><div class="radio-cards">
        <label class="radio-card"><input type="radio" name="mode" value="waves" ${count > 3 ? 'checked' : ''}><div>In waves<small>Update a few endpoints at a time. The next wave starts once every agent in the current one has checked back in on the new build; offline endpoints wait for a later wave.</small></div></label>
        <label class="radio-card"><input type="radio" name="mode" value="all" ${count > 3 ? '' : 'checked'}><div>All at once<small>Every endpoint updates as soon as it receives the job.</small></div></label>
      </div></div>
      <div class="grid g2" id="au-waves">
        <label>Endpoints per wave<input type="number" name="batch" min="1" max="${Math.max(1, count)}" value="${batch}"><span class="faint" style="font-weight:400" id="au-n"></span></label>
        <label>Halt after this many failures<input type="number" name="fails" min="1" value="1"><span class="faint" style="font-weight:400">Remaining endpoints are left on their current agent</span></label>
      </div>
      <div class="form-error"></div>`,
    foot: '<button class="btn" data-close type="button">Cancel</button><button class="btn btn-primary" data-go type="button">Start update</button>',
    onMount: (el, close) => {
      const sync = () => {
        const waves = $('input[name=mode]:checked', el).value === 'waves';
        $('#au-waves').hidden = !waves;
        const b = Math.max(1, +$('input[name=batch]', el).value || 1);
        $('#au-n').textContent = `${Math.ceil(count / b)} wave${Math.ceil(count / b) === 1 ? '' : 's'}`;
      };
      el.addEventListener('input', sync);
      sync();
      $('[data-go]', el).addEventListener('click', async () => {
        const waves = $('input[name=mode]:checked', el).value === 'waves';
        const params = waves ? { rollout: { batch_size: Math.max(1, +$('input[name=batch]', el).value || 1), max_failures: Math.max(1, +$('input[name=fails]', el).value || 1) } } : {};
        const a = await createAction({ kind: 'update_agent', endpoint_ids: endpointIds, filter, params });
        if (a) { close(); location.hash = `#/actions/${a.id}`; }
      });
    },
  });
}

async function simpleAction(kind, endpointIds, label) {
  if (kind === 'reboot' && !(await confirmModal('Reboot endpoints', `Reboot ${esc(label)}? Users will be disconnected.`, 'Reboot', true))) return null;
  if (kind === 'update_agent' && !(await confirmModal('Update agent', `Update the Ranium agent on ${esc(label)} to the build this server distributes? Each agent downloads it, verifies its SHA-256, replaces itself and restarts (a few seconds offline).`, 'Update agent'))) return null;
  return createAction({ kind, endpoint_ids: endpointIds });
}

function tagsModal(endpoints, onDone) {
  const common = endpoints.length === 1 ? endpoints[0].tags.join(', ') : '';
  modal({
    title: endpoints.length === 1 ? `Tags for ${endpoints[0].hostname}` : `Tag ${endpoints.length} endpoints`,
    body: `${endpoints.length > 1 ? '<label class="inline"><input type="radio" name="op" value="add" checked> Add tags</label><label class="inline"><input type="radio" name="op" value="remove"> Remove tags</label><label class="inline"><input type="radio" name="op" value="set"> Replace all tags</label>' : ''}
      <label>Tags (comma separated)<input name="tags" value="${esc(common)}" placeholder="prod, web, dmz"></label><div class="form-error"></div>`,
    foot: '<button class="btn" data-close type="button">Cancel</button><button class="btn btn-primary" data-go type="button">Save</button>',
    onMount: (el, close) => {
      $('[data-go]', el).addEventListener('click', async () => {
        const tags = $('input[name=tags]', el).value.split(',').map((t) => t.trim()).filter(Boolean);
        const op = endpoints.length === 1 ? 'set' : $('input[name=op]:checked', el).value;
        try {
          for (const e of endpoints) {
            let next = tags;
            if (op === 'add') next = [...new Set([...e.tags, ...tags])];
            if (op === 'remove') next = e.tags.filter((t) => !tags.includes(t));
            await api('PATCH', `/api/endpoints/${e.id}`, { tags: next });
          }
          close(); toast('Tags saved', 'ok'); onDone && onDone();
        } catch (err) { $('.form-error', el).textContent = err.message; }
      });
    },
  });
}

// ---------------------------------------------------------------- router
let current = null; // { cleanup }
const routes = [
  [/^\/?$/, 'dashboard', viewDashboard],
  [/^\/endpoints\/?$/, 'endpoints', viewEndpoints],
  [/^\/endpoints\/([\w-]+)$/, 'endpoints', viewEndpoint],
  [/^\/interact\/?$/, 'interact', viewInteract],
  [/^\/interact\/(\d+)$/, 'interact', viewInteract],
  [/^\/patches\/?$/, 'patches', viewPatches],
  [/^\/actions\/?$/, 'actions', viewActions],
  [/^\/actions\/(\d+)$/, 'actions', viewAction],
  [/^\/settings\/?$/, 'settings', viewSettings],
];

// Shared cross-view state (e.g. endpoints selected for a question).
const handoff = { questionTargets: null };

function route() {
  if (current && current.cleanup) current.cleanup();
  current = null;
  $('#modal-root').innerHTML = '';
  $('#tooltip').hidden = true;
  const path = location.hash.replace(/^#/, '').split('?')[0] || '/';
  for (const [re, nav, fn] of routes) {
    const m = path.match(re);
    if (m) {
      $$('.nav').forEach((a) => a.classList.toggle('active', a.dataset.nav === nav));
      const el = $('#view');
      el.innerHTML = '';
      current = { cleanup: fn(el, ...m.slice(1)) };
      window.scrollTo(0, 0);
      return;
    }
  }
  $('#view').innerHTML = '<div class="empty"><strong>Not found</strong><a href="#/">Back to dashboard</a></div>';
}

// poller runs fn now and every `ms` while the view is mounted.
function poller(fn, ms = 5000) {
  let stopped = false, t;
  const tick = async () => {
    try { await fn(); } catch (e) { if (!(e instanceof ApiError && e.message === 'Signed out')) console.error(e); }
    if (!stopped) t = setTimeout(tick, document.hidden ? ms * 3 : ms);
  };
  tick();
  return () => { stopped = true; clearTimeout(t); };
}

const RANGES = [['1h', 3600], ['6h', 21600], ['24h', 86400], ['7d', 604800]];
function rangeSeg(cur) {
  return `<div class="seg" role="group" aria-label="Time range">${RANGES.map(([l, v]) => `<button type="button" data-range="${v}" class="${v === cur ? 'on' : ''}">${l}</button>`).join('')}</div>`;
}

// ---------------------------------------------------------------- dashboard
function viewDashboard(el) {
  let range = 86400;
  el.innerHTML = `<div class="page-head"><h1>Dashboard</h1><span class="sub" id="d-sub"></span></div>
    <div class="kpis" id="d-kpis"></div>
    <div class="grid g2" style="margin-bottom:16px">
      <div class="card"><div class="card-head"><h2>Fleet CPU</h2><span class="spacer"></span><span class="muted" style="font-size:12px">average across endpoints</span></div><div id="c-cpu"></div></div>
      <div class="card"><div class="card-head"><h2>Fleet memory</h2><span class="spacer"></span>${rangeSeg(range)}</div><div id="c-mem"></div></div>
    </div>
    <div class="grid g3" style="margin-bottom:16px">
      <div class="card"><h2>Highest CPU</h2><div class="rank" id="t-cpu"></div></div>
      <div class="card"><h2>Highest memory</h2><div class="rank" id="t-mem"></div></div>
      <div class="card"><h2>Fullest disk</h2><div class="rank" id="t-disk"></div></div>
    </div>
    <div class="grid g2">
      <div class="card"><h2>Operating systems</h2><div class="stack" id="d-os" style="gap:8px"></div></div>
      <div class="card"><div class="card-head"><h2>Recent actions</h2><span class="spacer"></span><a href="#/actions">View all</a></div><div id="d-actions"></div></div>
    </div>`;

  $('.seg', el).addEventListener('click', (e) => {
    const b = e.target.closest('[data-range]');
    if (!b) return;
    range = +b.dataset.range;
    $$('.seg button', el).forEach((x) => x.classList.toggle('on', x === b));
    loadCharts();
  });

  const rankList = (rows) => (rows.length ? rows.map((r) => `<div class="rank-row"><a href="#/endpoints/${esc(r.id)}">${esc(r.hostname)}</a>${meter(r.value)}</div>`).join('')
    : '<div class="faint">No online endpoints</div>');

  const loadSummary = async () => {
    const s = await get('/api/summary');
    if (!s.total) {
      $('#d-kpis').innerHTML = '';
      $('#d-sub').textContent = '';
      $('#d-kpis').innerHTML = `<div class="card" style="grid-column:1/-1"><div class="empty"><strong>No endpoints yet</strong>Install the agent on a machine to start monitoring it. <a href="#/settings">Get the install command →</a></div></div>`;
    } else {
      $('#d-sub').textContent = `${s.online} of ${s.total} endpoints online`;
      $('#d-kpis').innerHTML = `
        <a class="kpi" href="#/endpoints"><div class="label">Endpoints online</div><div class="value">${s.online}<small> / ${s.total}</small></div><div class="foot">${s.total - s.online} offline</div></a>
        <a class="kpi" href="#/patches"><div class="label">Security updates pending</div><div class="value">${s.security_updates}</div><div class="foot">on ${s.needs_security} endpoint${s.needs_security === 1 ? '' : 's'}</div></a>
        <a class="kpi" href="#/patches"><div class="label">Endpoints needing patches</div><div class="value">${s.needs_updates}</div><div class="foot">${s.total_updates} updates in total</div></a>
        <a class="kpi" href="#/endpoints?filter=reboot"><div class="label">Reboot pending</div><div class="value">${s.reboot_required}</div><div class="foot">to finish installing updates</div></a>
        <a class="kpi" href="#/endpoints"><div class="label">Scan health</div><div class="value">${s.scan_errors + s.stale_scans}</div><div class="foot">${s.scan_errors} failed · ${s.stale_scans} older than 24h</div></a>`;
    }
    $('#t-cpu').innerHTML = rankList(s.top_cpu);
    $('#t-mem').innerHTML = rankList(s.top_mem);
    $('#t-disk').innerHTML = rankList(s.top_disk);
    const maxOS = Math.max(1, ...s.platforms.map((p) => p.count));
    $('#d-os').innerHTML = s.platforms.length ? s.platforms.map((p) => `<div class="hbar"><span>${esc(p.name)}</span><div class="track"><i style="width:${(p.count / maxOS) * 100}%"></i></div><span class="n">${p.count}</span></div>`).join('')
      : '<div class="faint">No data</div>';
    $('#d-actions').innerHTML = s.recent_actions.length ? `<div class="table-wrap" style="margin:0 -18px -16px;border:0;border-radius:0"><table><tbody>${s.recent_actions.map((a) => `
      <tr class="clickable" data-href="#/actions/${a.id}"><td><strong>${esc(a.name)}</strong><div class="faint" style="font-size:12px">${esc(a.target)} · ${ago(a.created_at)}</div></td>
      <td style="width:40%">${progressBar(a.counts, a.total)}<div class="faint" style="font-size:12px;margin-top:4px">${esc(progressText(a))}</div></td></tr>`).join('')}</tbody></table></div>`
      : '<div class="faint">No actions yet</div>';
  };
  const loadCharts = async () => {
    const m = await get(`/api/fleet/metrics?range=${range}`);
    lineChart($('#c-cpu'), m.points, [{ key: 'cpu', label: 'CPU', color: 'var(--series-1)' }], { range, max: 100, unit: '%' });
    lineChart($('#c-mem'), m.points, [{ key: 'mem', label: 'Memory', color: 'var(--series-1)' }], { range, max: 100, unit: '%' });
  };
  const stop1 = poller(loadSummary, 5000);
  const stop2 = poller(loadCharts, 30000);
  return () => { stop1(); stop2(); };
}

document.addEventListener('click', (ev) => {
  const tr = ev.target.closest('tr[data-href]');
  if (tr && !ev.target.closest('a,button,input,label')) location.hash = tr.dataset.href;
});

// ---------------------------------------------------------------- endpoints
function viewEndpoints(el) {
  const qs = new URLSearchParams(location.hash.split('?')[1] || '');
  const st = { list: [], selected: new Set(), q: '', os: '', pm: '', tag: '', status: qs.get('filter') || '', sort: 'hostname', dir: 1 };
  el.innerHTML = `<div class="page-head"><h1>Endpoints</h1><span class="sub" id="e-count"></span></div>
    <div class="toolbar">
      <input class="search" type="search" placeholder="Search hostname, IP, OS…" id="f-q">
      <select id="f-status"><option value="">All statuses</option><option value="online">Online</option><option value="offline">Offline</option><option value="updates">Needs updates</option><option value="security">Needs security updates</option><option value="reboot">Reboot pending</option><option value="agent">Agent update available</option></select>
      <select id="f-os"><option value="">All OS</option><option value="linux">Linux</option><option value="windows">Windows</option></select>
      <select id="f-pm"><option value="">All package managers</option><option>apt</option><option>dnf</option><option>apk</option><option>windows</option></select>
      <select id="f-tag"><option value="">All tags</option></select>
    </div>
    <div class="selbar" id="selbar" hidden>
      <strong id="sel-n"></strong>
      <button class="btn btn-sm" data-act="scan" type="button">Scan for updates</button>
      <button class="btn btn-sm btn-primary" data-act="patch" type="button">Deploy patches…</button>
      <button class="btn btn-sm" data-act="ask" type="button">Ask a question…</button>
      <button class="btn btn-sm" data-act="tag" type="button">Tag…</button>
      <button class="btn btn-sm" data-act="update_agent" type="button">Update agent…</button>
      <button class="btn btn-sm btn-danger" data-act="reboot" type="button">Reboot…</button>
      <span class="spacer" style="flex:1"></span>
      <button class="btn btn-sm btn-ghost" data-act="clear" type="button">Clear selection</button>
    </div>
    <div class="table-wrap"><table>
      <thead><tr><th class="check"><input type="checkbox" id="sel-all" aria-label="Select all"></th>
        <th class="sortable" data-sort="status">Status</th><th class="sortable" data-sort="hostname">Hostname</th><th class="sortable" data-sort="os">Operating system</th><th>IP address</th>
        <th class="sortable" data-sort="cpu">CPU</th><th class="sortable" data-sort="mem">Memory</th><th class="sortable" data-sort="disk">Disk</th>
        <th class="sortable" data-sort="updates">Updates</th><th class="sortable" data-sort="seen">Last seen</th></tr></thead>
      <tbody id="e-body"></tbody></table></div>`;
  $('#f-status').value = st.status;

  const filtered = () => {
    const q = st.q.toLowerCase();
    return st.list.filter((e) => {
      if (q && !`${e.hostname} ${(e.info.ips || []).join(' ')} ${osLabel(e.info)} ${e.tags.join(' ')}`.toLowerCase().includes(q)) return false;
      if (st.os && e.info.os !== st.os) return false;
      if (st.pm && e.info.pkg_manager !== st.pm) return false;
      if (st.tag && !e.tags.includes(st.tag)) return false;
      switch (st.status) {
        case 'online': return e.online;
        case 'offline': return !e.online;
        case 'updates': return e.update_count > 0;
        case 'security': return e.security_count > 0;
        case 'reboot': return e.reboot_required;
        case 'agent': return e.agent_update_available;
      }
      return true;
    });
  };
  const sortKey = {
    status: (e) => (e.online ? 0 : 1), hostname: (e) => e.hostname.toLowerCase(), os: (e) => osLabel(e.info).toLowerCase(),
    cpu: (e) => -e.metrics.cpu_percent || 0, mem: (e) => -e.metrics.mem_percent || 0, disk: (e) => -maxDisk(e.metrics),
    updates: (e) => -(e.security_count * 1000 + e.update_count), seen: (e) => -e.last_seen,
  };

  const render = () => {
    const rows = filtered().sort((a, b) => { const x = sortKey[st.sort](a), y = sortKey[st.sort](b); return (x < y ? -1 : x > y ? 1 : 0) * st.dir; });
    $('#e-count').textContent = `${st.list.filter((e) => e.online).length} online · ${st.list.length} total`;
    // Drop selections that no longer exist.
    const ids = new Set(st.list.map((e) => e.id));
    [...st.selected].forEach((id) => ids.has(id) || st.selected.delete(id));
    $('#selbar').hidden = st.selected.size === 0;
    $('#sel-n').textContent = `${st.selected.size} selected`;
    $('#sel-all').checked = rows.length > 0 && rows.every((e) => st.selected.has(e.id));
    if (!st.list.length) {
      $('#e-body').innerHTML = `<tr><td colspan="10"><div class="empty"><strong>No endpoints have enrolled yet</strong>Install the agent from <a href="#/settings">Settings</a>; machines appear here within seconds.</div></td></tr>`;
      return;
    }
    if (!rows.length) { $('#e-body').innerHTML = '<tr><td colspan="10"><div class="empty">No endpoints match these filters.</div></td></tr>'; return; }
    $('#e-body').innerHTML = rows.map((e) => {
      const m = e.metrics || {};
      const upd = e.update_count
        ? `<span class="num">${e.update_count}</span>${e.security_count ? ` <span class="badge critical" title="Security updates"><span class="ico">▲</span>${e.security_count} sec</span>` : ''}`
        : (e.scanned_at ? '<span class="pill" style="color:var(--good-ink)">✓ Up to date</span>' : '<span class="faint">Not scanned</span>');
      return `<tr class="clickable" data-href="#/endpoints/${esc(e.id)}">
        <td class="check"><input type="checkbox" data-sel="${esc(e.id)}" ${st.selected.has(e.id) ? 'checked' : ''} aria-label="Select ${esc(e.hostname)}"></td>
        <td>${onlinePill(e)}</td>
        <td><a href="#/endpoints/${esc(e.id)}"><strong>${esc(e.hostname)}</strong></a>${e.reboot_required ? ' <span class="badge warning" title="Reboot pending"><span class="ico">⟳</span>Reboot</span>' : ''}${e.agent_update_available ? ' <span class="badge info" title="This server distributes a different agent build">Agent update</span>' : ''}
          <div>${e.tags.map((t) => `<span class="tag">${esc(t)}</span>`).join('')}</div></td>
        <td class="nowrap">${esc(osLabel(e.info))}<div class="faint" style="font-size:12px">${esc(e.info.pkg_manager || '')} · ${esc(e.info.arch || '')}</div></td>
        <td class="mono">${esc((e.info.ips || [])[0] || '–')}</td>
        <td>${e.online ? meter(m.cpu_percent) : '<span class="faint">–</span>'}</td>
        <td>${e.online ? meter(m.mem_percent) : '<span class="faint">–</span>'}</td>
        <td>${meter(maxDisk(m))}</td>
        <td class="nowrap">${upd}${e.scan_error ? ' <span class="badge critical" title="' + esc(e.scan_error) + '">Scan error</span>' : ''}</td>
        <td class="nowrap faint">${ago(e.last_seen)}</td></tr>`;
    }).join('');
  };

  const load = async () => {
    st.list = await get('/api/endpoints');
    const tags = [...new Set(st.list.flatMap((e) => e.tags))].sort();
    const sel = $('#f-tag');
    const cur = sel.value;
    sel.innerHTML = '<option value="">All tags</option>' + tags.map((t) => `<option>${esc(t)}</option>`).join('');
    sel.value = tags.includes(cur) ? cur : '';
    render();
  };

  $('#f-q').addEventListener('input', (e) => { st.q = e.target.value; render(); });
  [['#f-status', 'status'], ['#f-os', 'os'], ['#f-pm', 'pm'], ['#f-tag', 'tag']].forEach(([s, k]) => $(s).addEventListener('change', (e) => { st[k] = e.target.value; render(); }));
  $('thead', el).addEventListener('click', (e) => {
    const th = e.target.closest('[data-sort]');
    if (!th) return;
    st.dir = st.sort === th.dataset.sort ? -st.dir : 1;
    st.sort = th.dataset.sort;
    render();
  });
  $('#sel-all').addEventListener('change', (e) => { filtered().forEach((x) => (e.target.checked ? st.selected.add(x.id) : st.selected.delete(x.id))); render(); });
  $('#e-body').addEventListener('change', (e) => {
    const id = e.target.dataset.sel;
    if (!id) return;
    e.target.checked ? st.selected.add(id) : st.selected.delete(id);
    render();
  });
  $('#selbar').addEventListener('click', async (e) => {
    const act = e.target.closest('[data-act]')?.dataset.act;
    if (!act) return;
    const ids = [...st.selected];
    const eps = st.list.filter((x) => st.selected.has(x.id));
    const label = `${ids.length} endpoint${ids.length === 1 ? '' : 's'}`;
    if (act === 'clear') { st.selected.clear(); render(); }
    if (act === 'scan' || act === 'reboot') { if (await simpleAction(act, ids, label)) load(); }
    if (act === 'update_agent') {
      const n = eps.filter((x) => x.agent_update_available).length;
      if (!n) toast('The selected agents are already up to date', '');
      else agentUpdateModal({ target: `${label} selected`, endpointIds: ids, count: n });
    }
    if (act === 'patch') patchModal({ target: `${label} selected`, endpointIds: ids, count: ids.length });
    if (act === 'tag') tagsModal(eps, load);
    if (act === 'ask') { handoff.questionTargets = eps.map((x) => ({ id: x.id, hostname: x.hostname })); location.hash = '#/interact'; }
  });
  return poller(load, 5000);
}

// ---------------------------------------------------------------- endpoint detail
function viewEndpoint(el, id) {
  let range = 3600;
  const st = { ep: null, selected: new Set(), updFilter: '' };
  el.innerHTML = '<div class="muted">Loading…</div>';
  let mounted = false;

  const mount = () => {
    el.innerHTML = `
      <div class="crumb"><a href="#/endpoints">Endpoints</a> /</div>
      <div class="page-head"><h1 id="ep-name"></h1><span id="ep-status"></span><span class="spacer"></span>
        <div class="btn-group">
          <button class="btn" data-act="scan" type="button">Scan now</button>
          <button class="btn btn-primary" data-act="patch" type="button">Deploy patches…</button>
          <button class="btn" data-act="tags" type="button">Tags…</button>
          <button class="btn" data-act="update_agent" type="button" hidden>Update agent</button>
          <button class="btn btn-danger" data-act="reboot" type="button">Reboot</button>
          <button class="btn btn-ghost btn-danger" data-act="delete" type="button">Remove</button>
        </div></div>
      <div class="grid g3" style="margin-bottom:16px">
        <div class="card"><h2>System</h2><dl class="kv" id="ep-info"></dl></div>
        <div class="card" style="grid-column: span 2"><div class="card-head"><h2>Live</h2><span class="spacer"></span><span class="faint" id="ep-sampled" style="font-size:12px"></span></div>
          <div class="stat-row" id="ep-live"></div>
          <h3 style="margin-top:18px">Filesystems</h3><div id="ep-disks"></div></div>
      </div>
      <div class="card" style="margin-bottom:16px"><div class="card-head"><h2>Performance</h2><span class="spacer"></span>${rangeSeg(range)}</div>
        <div class="grid g2" id="ep-charts">
          <div><div class="chart-title"><strong>CPU</strong></div><div id="c-cpu"></div></div>
          <div><div class="chart-title"><strong>Memory</strong></div><div id="c-mem"></div></div>
          <div><div class="chart-title"><strong>Disk (fullest filesystem)</strong></div><div id="c-disk"></div></div>
          <div><div class="chart-title"><strong>Network</strong><span class="legend"><span><i style="background:var(--series-1)"></i>Received</span><span><i style="background:var(--series-2)"></i>Sent</span></span></div><div id="c-net"></div></div>
        </div></div>
      <div class="card" style="margin-bottom:16px"><div class="card-head"><h2>Processes</h2><span class="faint" id="proc-meta" style="font-size:12px"></span><span class="spacer"></span>
          <input type="search" placeholder="Filter processes…" id="proc-q" style="height:28px;width:200px" hidden>
          <button class="btn btn-sm btn-primary" id="proc-toggle" type="button">Start live view</button></div>
        <div id="proc-body"></div></div>
      <div class="card" style="margin-bottom:16px"><div class="card-head"><h2 id="upd-title">Available updates</h2><span class="faint" id="upd-scan" style="font-size:12px"></span><span class="spacer"></span>
          <input type="search" placeholder="Filter updates…" id="upd-q" style="height:28px;width:200px">
          <button class="btn btn-sm btn-primary" data-act="install-selected" type="button" disabled>Install selected</button></div>
        <div id="upd-err"></div>
        <div class="table-wrap"><table><thead><tr><th class="check"><input type="checkbox" id="upd-all" aria-label="Select all updates"></th><th>Update</th><th>Installed</th><th>Available</th><th>Severity</th><th>Source</th></tr></thead><tbody id="upd-body"></tbody></table></div></div>
      <div class="card"><h2>Recent jobs</h2><div class="table-wrap"><table><thead><tr><th>Action</th><th>Status</th><th>Started</th><th>Duration</th><th></th></tr></thead><tbody id="ep-jobs"></tbody></table></div></div>`;
    mounted = true;
    renderProcs();
    $('#proc-toggle').addEventListener('click', () => (live.on ? liveStop() : liveStart()));
    $('#proc-q').addEventListener('input', (e) => { live.q = e.target.value.toLowerCase(); renderProcs(); });
    $('#proc-body').addEventListener('click', (e) => {
      const th = e.target.closest('[data-psort]');
      if (!th) return;
      const k = th.dataset.psort;
      live.dir = live.sort === k ? -live.dir : (['name', 'user', 'status'].includes(k) ? 1 : -1);
      live.sort = k;
      renderProcs();
    });

    $('.seg', el).addEventListener('click', (e) => {
      const b = e.target.closest('[data-range]');
      if (!b) return;
      range = +b.dataset.range;
      $$('.seg button', el).forEach((x) => x.classList.toggle('on', x === b));
      loadCharts();
    });
    $('#upd-q').addEventListener('input', (e) => { st.updFilter = e.target.value.toLowerCase(); renderUpdates(); });
    $('#upd-all').addEventListener('change', (e) => { visibleUpdates().forEach((u) => (e.target.checked ? st.selected.add(u.id) : st.selected.delete(u.id))); renderUpdates(); });
    $('#upd-body').addEventListener('change', (e) => { const u = e.target.dataset.upd; if (u) { e.target.checked ? st.selected.add(u) : st.selected.delete(u); renderUpdates(); } });
    el.addEventListener('click', async (e) => {
      const act = e.target.closest('[data-act]')?.dataset.act;
      if (!act || !st.ep) return;
      const ep = st.ep;
      if (act === 'scan') { if (await simpleAction('scan', [id], ep.hostname)) setTimeout(loadJobs, 800); }
      if (act === 'reboot') { if (await simpleAction('reboot', [id], ep.hostname)) setTimeout(loadJobs, 800); }
      if (act === 'update_agent') { if (await simpleAction('update_agent', [id], ep.hostname)) setTimeout(loadJobs, 800); }
      if (act === 'patch') patchModal({ target: ep.hostname, endpointIds: [id], count: 1 });
      if (act === 'tags') tagsModal([ep], load);
      if (act === 'install-selected') {
        const pk = ep.updates.filter((u) => st.selected.has(u.id)).map((u) => ({ id: u.id, label: u.name }));
        patchModal({ target: ep.hostname, endpointIds: [id], packages: pk, count: 1 });
      }
      if (act === 'delete') {
        if (await confirmModal('Remove endpoint', `Remove <strong>${esc(ep.hostname)}</strong> and its history? If the agent is still installed it will re-enroll as a new endpoint; uninstall it first with <code>ranium-agent uninstall</code>.`, 'Remove', true)) {
          await api('DELETE', `/api/endpoints/${id}`);
          toast('Endpoint removed', 'ok');
          location.hash = '#/endpoints';
        }
      }
    });
  };

  const visibleUpdates = () => (st.ep?.updates || []).filter((u) => !st.updFilter || `${u.name} ${u.title || ''} ${u.kb || ''}`.toLowerCase().includes(st.updFilter));

  const renderUpdates = () => {
    const e = st.ep;
    const ids = new Set(e.updates.map((u) => u.id));
    [...st.selected].forEach((x) => ids.has(x) || st.selected.delete(x));
    $('#upd-title').textContent = e.update_count ? `Available updates (${e.update_count}${e.security_count ? `, ${e.security_count} security` : ''})` : 'Available updates';
    $('#upd-scan').textContent = e.scanned_at ? `scanned ${ago(e.scanned_at)}` : 'not scanned yet';
    $('#upd-err').innerHTML = e.scan_error ? `<div class="callout" style="margin-bottom:12px"><strong>Last scan failed:</strong> ${esc(e.scan_error)}</div>` : '';
    const btn = $('[data-act=install-selected]', el);
    btn.disabled = st.selected.size === 0;
    btn.textContent = st.selected.size ? `Install ${st.selected.size} selected` : 'Install selected';
    const rows = visibleUpdates();
    $('#upd-all').checked = rows.length > 0 && rows.every((u) => st.selected.has(u.id));
    if (!e.updates.length) {
      $('#upd-body').innerHTML = `<tr><td colspan="6"><div class="empty">${e.scanned_at ? '<strong style="color:var(--good-ink)">✓ Up to date</strong>No updates available as of the last scan.' : 'Waiting for the first scan…'}</div></td></tr>`;
      return;
    }
    $('#upd-body').innerHTML = rows.map((u) => `<tr>
      <td class="check"><input type="checkbox" data-upd="${esc(u.id)}" ${st.selected.has(u.id) ? 'checked' : ''} aria-label="Select ${esc(u.name)}"></td>
      <td><strong>${esc(u.name)}</strong>${u.title && u.title !== u.name ? `<div class="faint" style="font-size:12px">${esc(u.title)}</div>` : ''}</td>
      <td class="mono faint">${esc(u.current_version || '–')}</td><td class="mono">${esc(u.new_version || (u.size_bytes ? fmtBytes(u.size_bytes) : '–'))}</td>
      <td class="nowrap">${sevBadge(u.severity, u.security)}</td><td class="faint" style="font-size:12.5px">${esc(u.repo || '')}</td></tr>`).join('');
  };

  const load = async () => {
    let e;
    try { e = await get(`/api/endpoints/${id}`); } catch (err) {
      el.innerHTML = `<div class="empty"><strong>${esc(err.message)}</strong><a href="#/endpoints">Back to endpoints</a></div>`;
      throw err;
    }
    if (!mounted) { mount(); loadCharts(); }
    e.updates = e.updates || []; // omitted from the JSON when empty
    st.ep = e;
    const i = e.info, m = e.metrics || {};
    $('#ep-name').textContent = e.hostname;
    $('#ep-status').innerHTML = `${onlinePill(e)} ${e.reboot_required ? '<span class="badge warning"><span class="ico">⟳</span>Reboot pending</span>' : ''} ${e.tags.map((t) => `<span class="tag">${esc(t)}</span>`).join('')}`;
    $('#ep-info').innerHTML = [
      ['OS', osLabel(i)], ['Kernel', i.kernel_version], ['Architecture', i.arch], ['Package manager', i.pkg_manager],
      ['CPU', `${i.cpu_model || '–'}${i.cpu_cores ? ` (${i.cpu_cores} threads)` : ''}`], ['Memory', fmtBytes(i.mem_total)],
      ['IP addresses', (i.ips || []).join(', ') || '–'], ['Uptime', fmtDuration(m.uptime)], ['Agent', `${i.agent_version || '–'}${e.agent_update_available ? ' · update available' : ''}`],
      ['Enrolled', fmtTime(e.first_seen)], ['Last seen', `${ago(e.last_seen)}`], ['Endpoint ID', e.id],
    ].map(([k, v]) => `<dt>${k}</dt><dd>${esc(v || '–')}</dd>`).join('');
    $('[data-act=update_agent]', el).hidden = !e.agent_update_available;
    $('#proc-toggle').disabled = !e.online && !live.on;
    $('#ep-sampled').textContent = m.ts ? `sampled ${ago(m.ts)}` : '';
    const stat = (l, v) => `<div class="stat"><div class="label">${l}</div><div class="value">${v}</div></div>`;
    $('#ep-live').innerHTML = stat('CPU', fmtPct(m.cpu_percent)) + stat('Memory', fmtPct(m.mem_percent)) + stat('Swap', fmtPct(m.swap_percent))
      + (i.os !== 'windows' ? stat('Load (1m)', (m.load1 ?? 0).toFixed(2)) : '') + stat('Processes', m.procs ?? '–')
      + stat('Net in', fmtRate(m.net_rx_bps)) + stat('Net out', fmtRate(m.net_tx_bps));
    $('#ep-disks').innerHTML = (m.disks || []).length ? `<div class="table-wrap" style="border:0"><table><thead><tr><th>Mount</th><th>Type</th><th>Used</th><th>Size</th><th style="width:30%">Usage</th></tr></thead><tbody>
      ${m.disks.map((d) => `<tr><td class="mono">${esc(d.mount)}</td><td class="faint">${esc(d.fstype)}</td><td class="num">${fmtBytes(d.used)}</td><td class="num">${fmtBytes(d.total)}</td><td>${meter(d.percent)}</td></tr>`).join('')}</tbody></table></div>` : '<div class="faint">No data</div>';
    renderUpdates();
    loadJobs();
  };
  const loadJobs = async () => {
    const jobs = await get(`/api/endpoints/${id}/jobs`);
    $('#ep-jobs').innerHTML = jobs.length ? jobs.slice(0, 15).map((j) => `<tr>
      <td><a href="#/actions/${j.action_id}">${esc(j.action_name)}</a> <span class="faint">#${j.action_id}</span></td><td>${statusPill(j.status)}</td>
      <td class="faint nowrap">${j.started_at ? ago(j.started_at) : '–'}</td>
      <td class="faint num">${j.finished_at && j.started_at ? fmtDuration(Math.max(60, j.finished_at - j.started_at)).replace(/^1m$/, '< 1m') : (j.status === 'running' ? 'running…' : '–')}</td>
      <td class="right"><button class="btn btn-sm" data-job="${j.id}" type="button">Output</button></td></tr>`).join('')
      : '<tr><td colspan="5"><div class="empty">No jobs have run on this endpoint yet.</div></td></tr>';
  };
  const loadCharts = async () => {
    if (!mounted) return;
    const r = await get(`/api/endpoints/${id}/metrics?range=${range}`);
    const opts = { range, max: 100, unit: '%', height: 150 };
    lineChart($('#c-cpu'), r.points, [{ key: 'cpu', label: 'CPU', color: 'var(--series-1)' }], opts);
    lineChart($('#c-mem'), r.points, [{ key: 'mem', label: 'Memory', color: 'var(--series-1)' }], opts);
    lineChart($('#c-disk'), r.points, [{ key: 'disk', label: 'Disk', color: 'var(--series-1)' }], opts);
    lineChart($('#c-net'), r.points, [{ key: 'rx', label: 'Received', color: 'var(--series-1)' }, { key: 'tx', label: 'Sent', color: 'var(--series-2)' }],
      { range, height: 150, format: fmtRate, area: false });
  };
  // Live processes: streamed only while this panel is on. Stops on Stop, on
  // leaving the page, and while the tab is hidden (resuming when it's back);
  // the server also ends the stream if the console stops asking (30s lease).
  const live = { on: false, pausedHidden: false, timer: 0, snap: null, startedAt: 0, sort: 'cpu', dir: -1, q: '' };
  const liveStart = async () => {
    try {
      const r = await post(`/api/endpoints/${id}/processes`);
      Object.assign(live, { on: true, pausedHidden: false, snap: r.snapshot, startedAt: Date.now() / 1000 });
    } catch (err) { toast(err.message, 'error'); return; }
    renderProcs();
    liveTick();
  };
  const liveTick = () => {
    clearTimeout(live.timer);
    if (!live.on) return;
    live.timer = setTimeout(async () => {
      if (!live.on) return;
      try {
        const r = await get(`/api/endpoints/${id}/processes`);
        if (!r.active) { live.on = false; toast('Live process view ended', ''); }
        live.snap = r.snapshot || live.snap;
      } catch (_) { /* transient; keep trying */ }
      renderProcs();
      liveTick();
    }, 2000);
  };
  const liveStop = (opts = {}) => {
    clearTimeout(live.timer);
    if (live.on) api('DELETE', `/api/endpoints/${id}/processes`).catch(() => {});
    live.on = false;
    live.pausedHidden = !!opts.hidden;
    if (mounted) renderProcs();
  };
  const onVisibility = () => {
    if (document.hidden && live.on) liveStop({ hidden: true });
    else if (!document.hidden && live.pausedHidden) liveStart();
  };
  document.addEventListener('visibilitychange', onVisibility);

  const PCOLS = [['pid', 'PID', 'num'], ['name', 'Name', ''], ['user', 'User', ''], ['cpu', 'CPU', ''], ['rss', 'Memory', ''], ['io_r', 'Disk read', 'num'], ['io_w', 'Disk write', 'num'], ['threads', 'Threads', 'num'], ['status', 'State', '']];
  // A small bar plus value; CPU is per core so a busy process can pass 100%.
  const ubar = (pct, text, hot) => `<div class="ubar${hot ? ' hot' : ''}"><i style="width:${Math.min(100, Math.max(0, pct)).toFixed(1)}%"></i></div><span class="num">${text}</span>`;
  const ioRate = (n) => (n ? fmtRate(n) : '<span class="faint">–</span>');
  function renderProcs() {
    const body = $('#proc-body');
    if (!body) return;
    const btn = $('#proc-toggle');
    btn.textContent = live.on ? 'Stop' : 'Start live view';
    btn.classList.toggle('btn-primary', !live.on);
    $('#proc-q').hidden = !live.snap;
    const snap = live.snap;
    const fresh = snap && live.on && Date.now() / 1000 - snap.time < 10;
    $('#proc-meta').innerHTML = live.on
      ? (fresh ? '<span class="status running"><span class="ico"><span class="spin">◠</span></span>Live</span> · updates every 2s' : 'Waiting for the agent…')
      : (live.pausedHidden ? 'Paused while the tab is hidden' : (snap ? `Stopped · last snapshot ${ago(snap.time)}` : ''));
    if (!snap) {
      body.innerHTML = live.on
        ? '<div class="empty">Starting… the agent sends its first snapshot within a few seconds.</div>'
        : '<div class="empty"><strong>Live process list</strong>See what is using CPU and memory right now, like <code>top</code>. The agent only streams while this view is on.</div>';
      return;
    }
    const stat = (l, v) => `<div class="stat"><div class="label">${l}</div><div class="value">${v}</div></div>`;
    const q = live.q;
    const rows = snap.procs.filter((p) => !q || `${p.pid} ${p.name} ${p.user} ${p.cmd}`.toLowerCase().includes(q));
    const k = live.sort;
    rows.sort((a, b) => { const x = a[k] ?? '', y = b[k] ?? ''; return (typeof x === 'string' ? x.localeCompare(y) : x - y) * live.dir; });
    const shown = snap.total > snap.procs.length ? ` (busiest ${snap.procs.length} shown)` : '';
    body.innerHTML = `<div class="stat-row" style="margin-bottom:12px">${stat('CPU', fmtPct(snap.cpu_percent))}${stat('Memory', `${fmtPct(snap.mem_percent)} <span class="faint" style="font-size:12px">${fmtBytes(snap.mem_used)} / ${fmtBytes(snap.mem_total)}</span>`)}${st.ep && st.ep.info.os !== 'windows' ? stat('Load (1m)', (snap.load1 ?? 0).toFixed(2)) : ''}${stat('Disk I/O', `<span style="font-size:15px">↓ ${fmtRate(snap.io_r || 0)} · ↑ ${fmtRate(snap.io_w || 0)}</span>`)}${stat('Processes', `${snap.total}${shown ? `<span class="faint" style="font-size:12px">${shown}</span>` : ''}`)}</div>
      <div class="table-wrap proc-wrap"><table class="proc-table"><thead><tr>${PCOLS.map(([c, l, cls]) => `<th class="sortable ${cls}" data-psort="${c}">${l}${live.sort === c ? (live.dir < 0 ? ' ↓' : ' ↑') : ''}</th>`).join('')}</tr></thead><tbody>
      ${rows.length ? rows.map((p) => `<tr title="${esc(p.cmd || p.name)}">
        <td class="num mono">${p.pid}</td>
        <td class="proc-name"><strong>${esc(p.name || '?')}</strong>${p.cmd && p.cmd !== p.name ? `<span class="faint mono proc-cmd">${esc(p.cmd)}</span>` : ''}</td>
        <td class="faint">${esc(p.user || '')}</td>
        <td class="ucell">${ubar(p.cpu, `${p.cpu.toFixed(1)}%`, p.cpu >= 80)}</td>
        <td class="ucell">${ubar(p.mem, `${fmtBytes(p.rss)} <span class="faint">${p.mem.toFixed(1)}%</span>`, p.mem >= 25)}</td>
        <td class="num">${ioRate(p.io_r)}</td>
        <td class="num">${ioRate(p.io_w)}</td>
        <td class="num faint">${p.threads || ''}</td>
        <td class="faint">${esc(p.status || '')}</td></tr>`).join('') : `<tr><td colspan="${PCOLS.length}"><div class="empty">No processes match.</div></td></tr>`}
      </tbody></table></div>
      <p class="faint" style="font-size:12px;margin:8px 0 0">CPU is per core, like <code>top</code>: a process using two full cores shows 200%. Shows the top CPU users plus the biggest memory and disk users.</p>`;
  }

  const s1 = poller(load, 5000);
  const s2 = poller(loadCharts, 30000);
  return () => { s1(); s2(); liveStop(); document.removeEventListener('visibilitychange', onVisibility); };
}

// ---------------------------------------------------------------- interact
function viewInteract(el, actionId) {
  const targets = handoff.questionTargets;
  handoff.questionTargets = null;
  let sensors = [];
  el.innerHTML = `<div class="page-head"><h1>Interact</h1><span class="sub">Ask every endpoint a question and get answers in seconds</span></div>
    <form class="question" id="q-form">
      <span class="kw">Get</span>
      <select id="q-sensor" aria-label="Sensor"></select>
      <input id="q-arg" class="q-arg" placeholder="" hidden>
      <span class="kw">from</span>
      <select id="q-target" aria-label="Target">
        ${targets ? `<option value="sel">${targets.length} selected endpoint${targets.length === 1 ? '' : 's'}</option>` : ''}
        <option value="all">all endpoints</option><option value="os:linux">Linux endpoints</option><option value="os:windows">Windows endpoints</option>
        <option value="pm:apt">apt endpoints</option><option value="pm:dnf">dnf endpoints</option><option value="pm:apk">Alpine (apk) endpoints</option>
      </select>
      <button class="btn btn-primary" type="submit" style="height:36px">Ask</button>
      <span class="faint" id="q-desc" style="flex-basis:100%;font-size:12.5px"></span>
    </form>
    <div id="q-results"></div>
    <div class="card" style="margin-top:16px"><h2>Recent questions</h2><div class="table-wrap"><table><thead><tr><th>Question</th><th>Target</th><th>Asked</th><th>Responses</th></tr></thead><tbody id="q-recent"></tbody></table></div></div>`;

  const sensorSel = $('#q-sensor'), argIn = $('#q-arg');
  const syncArg = () => {
    const s = sensors.find((x) => x.name === sensorSel.value);
    argIn.hidden = !s?.arg_label;
    argIn.placeholder = s?.arg_label || '';
    $('#q-desc').textContent = s?.description || '';
  };
  sensorSel.addEventListener('change', syncArg);

  (async () => {
    sensors = await get('/api/sensors');
    sensorSel.innerHTML = sensors.map((s) => `<option value="${esc(s.name)}">${esc(s.label)}</option>`).join('');
    syncArg();
    // Tags become extra target options.
    const eps = await get('/api/endpoints');
    const tags = [...new Set(eps.flatMap((e) => e.tags))].sort();
    if (tags.length) $('#q-target').insertAdjacentHTML('beforeend', `<optgroup label="Tagged">${tags.map((t) => `<option value="tag:${esc(t)}">tag: ${esc(t)}</option>`).join('')}</optgroup>`);
  })();

  $('#q-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const t = $('#q-target').value;
    const req = { kind: 'sensor', params: { sensor: sensorSel.value, arg: argIn.hidden ? '' : argIn.value } };
    if (t === 'sel') req.endpoint_ids = targets.map((x) => x.id);
    else if (t.startsWith('os:')) req.filter = { os: t.slice(3) };
    else if (t.startsWith('pm:')) req.filter = { pkg_manager: t.slice(3) };
    else if (t.startsWith('tag:')) req.filter = { tag: t.slice(4) };
    const a = await createAction(req, { quiet: true });
    if (a) location.hash = `#/interact/${a.id}`;
  });

  let stopRes = null;
  if (actionId) {
    let expanded = new Set();
    let finished = false;
    const box = $('#q-results');
    box.addEventListener('click', (e) => {
      const tr = e.target.closest('tr[data-val]');
      if (!tr || e.target.closest('a')) return;
      const v = tr.dataset.val;
      expanded.has(v) ? expanded.delete(v) : expanded.add(v);
      draw(last);
    });
    let last = null;
    const draw = (r) => {
      last = r;
      const pct = r.total ? Math.round((r.answered / r.total) * 100) : 0;
      const maxC = Math.max(1, ...r.rows.map((x) => x.count));
      box.innerHTML = `<div class="card">
        <div class="card-head"><h2>${esc(r.action.name)}</h2><span class="faint">${esc(r.action.target)}</span><span class="spacer"></span>
          <span class="muted num">${r.answered} of ${r.total} answered${r.pending ? ` <span class="spin">◠</span>` : ''}</span></div>
        <div class="progress" style="margin-bottom:14px"><i class="p-succeeded" style="width:${pct}%"></i></div>
        ${r.rows.length ? `<div class="table-wrap"><table><thead><tr><th>Answer</th><th class="right" style="width:90px">Count</th><th style="width:35%"></th></tr></thead><tbody>
          ${r.rows.map((row) => `<tr class="clickable" data-val="${esc(row.value)}"><td class="mono">${expanded.has(row.value) ? '▾' : '▸'} ${esc(row.value)}</td>
            <td class="right num">${row.count}</td><td><div class="answer-bar" style="width:${(row.count / maxC) * 100}%"></div></td></tr>
            ${expanded.has(row.value) ? `<tr class="expand-row"><td colspan="3"><div class="chips">${row.endpoints.map((ep) => `<a class="chip" href="#/endpoints/${esc(ep.id)}">${esc(ep.hostname)}</a>`).join('')}</div></td></tr>` : ''}`).join('')}
          </tbody></table></div>` : `<div class="empty">${r.pending ? 'Waiting for answers…' : 'No answers.'}</div>`}
        ${r.errors.length ? `<h3 style="margin-top:16px">Errors (${r.errors.length})</h3><div class="table-wrap"><table><tbody>${r.errors.map((x) => `<tr><td><a href="#/endpoints/${esc(x.id)}">${esc(x.hostname)}</a></td><td class="mono" style="font-size:12px">${esc(x.error)}</td></tr>`).join('')}</tbody></table></div>` : ''}
        ${r.pending ? `<div class="faint" style="font-size:12.5px;margin-top:10px">Offline endpoints answer when they reconnect (until ${esc(fmtTime(r.action.expires_at))}).</div>` : ''}
      </div>`;
    };
    stopRes = poller(async () => {
      if (finished) return;
      const r = await get(`/api/actions/${actionId}/answers`);
      draw(r);
      if (!r.pending) finished = true;
      if (r.action.params?.sensor && sensors.length) { sensorSel.value = r.action.params.sensor; syncArg(); argIn.value = r.action.params.arg || ''; }
    }, 1500);
  }

  const stopRecent = poller(async () => {
    const list = await get('/api/actions?kind=sensor&limit=15');
    $('#q-recent').innerHTML = list.length ? list.map((a) => `<tr class="clickable" data-href="#/interact/${a.id}">
      <td><a href="#/interact/${a.id}">${esc(a.name)}</a></td><td class="faint">${esc(a.target)}</td><td class="faint nowrap">${ago(a.created_at)}</td>
      <td class="num">${(a.counts.succeeded || 0) + (a.counts.failed || 0)} / ${a.total}</td></tr>`).join('')
      : '<tr><td colspan="4"><div class="empty">No questions asked yet.</div></td></tr>';
  }, 10000);
  return () => { stopRes && stopRes(); stopRecent(); };
}

// ---------------------------------------------------------------- patches
function viewPatches(el) {
  const st = { groups: [], selected: new Set(), q: '', sec: false, pm: '', expanded: new Set() };
  el.innerHTML = `<div class="page-head"><h1>Patching</h1><span class="sub">Missing updates across the fleet, from each endpoint's most recent scan</span><span class="spacer"></span>
      <button class="btn" data-act="scan-all" type="button">Scan all endpoints</button>
      <button class="btn btn-primary" data-act="deploy-all" type="button">Deploy to fleet…</button></div>
    <div class="kpis" id="p-kpis"></div>
    <div class="toolbar">
      <input class="search" type="search" placeholder="Search packages, KBs…" id="p-q">
      <select id="p-pm"><option value="">All package managers</option><option>apt</option><option>dnf</option><option>apk</option><option>windows</option></select>
      <label class="inline"><input type="checkbox" id="p-sec"> Security only</label>
    </div>
    <div class="selbar" id="p-selbar" hidden><strong id="p-seln"></strong>
      <button class="btn btn-sm btn-primary" data-act="deploy-sel" type="button">Deploy selected…</button>
      <button class="btn btn-sm btn-ghost" data-act="clear" type="button">Clear</button></div>
    <div class="table-wrap"><table><thead><tr><th class="check"><input type="checkbox" id="p-all" aria-label="Select all"></th><th>Update</th><th>Platform</th><th>Severity</th><th>Available version</th><th class="right">Endpoints</th><th></th></tr></thead><tbody id="p-body"></tbody></table></div>
    <div class="card" style="margin-top:16px"><div class="card-head"><h2>Recent deployments</h2><span class="spacer"></span><a href="#/actions">All actions</a></div>
      <div class="table-wrap"><table><thead><tr><th>Deployment</th><th>Target</th><th>Started</th><th style="width:28%">Progress</th></tr></thead><tbody id="p-deps"></tbody></table></div></div>`;

  const visible = () => st.groups.filter((g) => (!st.sec || g.security) && (!st.pm || g.pkg_manager === st.pm)
    && (!st.q || `${g.name} ${g.title || ''} ${g.kb || ''}`.toLowerCase().includes(st.q)));

  const render = () => {
    const keys = new Set(st.groups.map((g) => g.key));
    [...st.selected].forEach((k) => keys.has(k) || st.selected.delete(k));
    const sec = st.groups.filter((g) => g.security);
    const eps = new Set(st.groups.flatMap((g) => g.endpoints.map((e) => e.id)));
    const crit = st.groups.filter((g) => g.severity === 'critical').length;
    $('#p-kpis').innerHTML = `
      <div class="kpi"><div class="label">Distinct missing updates</div><div class="value">${st.groups.length}</div></div>
      <div class="kpi"><div class="label">Security updates</div><div class="value">${sec.length}</div><div class="foot">${crit} rated critical</div></div>
      <div class="kpi"><div class="label">Endpoints affected</div><div class="value">${eps.size}</div></div>
      <div class="kpi"><div class="label">Total installs pending</div><div class="value">${st.groups.reduce((n, g) => n + g.endpoints.length, 0)}</div></div>`;
    const rows = visible();
    $('#p-selbar').hidden = !st.selected.size;
    $('#p-seln').textContent = `${st.selected.size} update${st.selected.size === 1 ? '' : 's'} selected`;
    $('#p-all').checked = rows.length > 0 && rows.every((g) => st.selected.has(g.key));
    if (!st.groups.length) { $('#p-body').innerHTML = '<tr><td colspan="7"><div class="empty"><strong style="color:var(--good-ink)">✓ Fleet is up to date</strong>No missing updates reported by any endpoint.</div></td></tr>'; return; }
    if (!rows.length) { $('#p-body').innerHTML = '<tr><td colspan="7"><div class="empty">No updates match these filters.</div></td></tr>'; return; }
    $('#p-body').innerHTML = rows.slice(0, 500).map((g) => {
      const vers = [...new Set(g.endpoints.map((e) => e.new_version).filter(Boolean))];
      const open = st.expanded.has(g.key);
      return `<tr>
        <td class="check"><input type="checkbox" data-sel="${esc(g.key)}" ${st.selected.has(g.key) ? 'checked' : ''} aria-label="Select ${esc(g.name)}"></td>
        <td><strong>${esc(g.name)}</strong>${g.title && g.title !== g.name ? `<div class="faint" style="font-size:12px">${esc(g.title)}</div>` : ''}</td>
        <td><span class="tag">${esc(g.pkg_manager)}</span></td>
        <td class="nowrap">${sevBadge(g.severity, g.security)}</td>
        <td class="mono" style="font-size:12px">${esc(vers.slice(0, 2).join(', ') || '–')}${vers.length > 2 ? ` +${vers.length - 2}` : ''}</td>
        <td class="right"><button class="btn btn-sm btn-ghost" data-exp="${esc(g.key)}" type="button">${open ? '▾' : '▸'} ${g.endpoints.length}</button></td>
        <td class="right"><button class="btn btn-sm" data-deploy="${esc(g.key)}" type="button">Deploy</button></td></tr>
        ${open ? `<tr class="expand-row"><td></td><td colspan="6"><div class="chips">${g.endpoints.map((e) => `<a class="chip" href="#/endpoints/${esc(e.id)}" title="${esc(e.current_version || '')} → ${esc(e.new_version || '')}">${esc(e.hostname)}</a>`).join('')}</div></td></tr>` : ''}`;
    }).join('') + (rows.length > 500 ? `<tr><td colspan="7" class="faint">Showing 500 of ${rows.length}; refine the filter to see more.</td></tr>` : '');
  };

  const deployGroups = (groups) => {
    const ids = [...new Set(groups.flatMap((g) => g.endpoints.map((e) => e.id)))];
    patchModal({
      target: `${ids.length} affected endpoint${ids.length === 1 ? '' : 's'}`, endpointIds: ids, count: ids.length,
      packages: [...new Map(groups.map((g) => [g.id, { id: g.id, label: g.name }])).values()],
    });
  };

  $('#p-q').addEventListener('input', (e) => { st.q = e.target.value.toLowerCase(); render(); });
  $('#p-pm').addEventListener('change', (e) => { st.pm = e.target.value; render(); });
  $('#p-sec').addEventListener('change', (e) => { st.sec = e.target.checked; render(); });
  $('#p-all').addEventListener('change', (e) => { visible().forEach((g) => (e.target.checked ? st.selected.add(g.key) : st.selected.delete(g.key))); render(); });
  $('#p-body').addEventListener('change', (e) => { const k = e.target.dataset.sel; if (k) { e.target.checked ? st.selected.add(k) : st.selected.delete(k); render(); } });
  el.addEventListener('click', async (e) => {
    const exp = e.target.closest('[data-exp]')?.dataset.exp;
    if (exp) { st.expanded.has(exp) ? st.expanded.delete(exp) : st.expanded.add(exp); render(); return; }
    const dep = e.target.closest('[data-deploy]')?.dataset.deploy;
    if (dep) { deployGroups(st.groups.filter((g) => g.key === dep)); return; }
    const act = e.target.closest('[data-act]')?.dataset.act;
    if (act === 'clear') { st.selected.clear(); render(); }
    if (act === 'deploy-sel') deployGroups(st.groups.filter((g) => st.selected.has(g.key)));
    if (act === 'deploy-all') patchModal({ target: 'All endpoints', filter: {} });
    if (act === 'scan-all') createAction({ kind: 'scan', filter: {} });
  });

  const s1 = poller(async () => { st.groups = await get('/api/patches'); render(); }, 15000);
  const s2 = poller(async () => {
    const deps = await get('/api/actions?kind=patch&limit=8');
    $('#p-deps').innerHTML = deps.length ? deps.map((a) => `<tr class="clickable" data-href="#/actions/${a.id}"><td><a href="#/actions/${a.id}">${esc(a.name)}</a></td>
      <td class="faint">${esc(a.target)}</td><td class="faint nowrap">${a.not_before > Date.now() / 1000 ? `scheduled ${esc(fmtTime(a.not_before))}` : ago(a.created_at)}</td>
      <td>${progressBar(a.counts, a.total)}<div class="faint" style="font-size:12px;margin-top:3px">${esc(progressText(a))}</div></td></tr>`).join('')
      : '<tr><td colspan="4"><div class="empty">No deployments yet.</div></td></tr>';
  }, 5000);
  return () => { s1(); s2(); };
}

// ---------------------------------------------------------------- actions
function viewActions(el) {
  el.innerHTML = `<div class="page-head"><h1>Actions</h1><span class="sub">Patch deployments, scans and reboots</span></div>
    <div class="table-wrap"><table><thead><tr><th>#</th><th>Action</th><th>Type</th><th>Target</th><th>Created</th><th style="width:26%">Progress</th></tr></thead><tbody id="a-body"></tbody></table></div>`;
  return poller(async () => {
    const list = await get('/api/actions?limit=200');
    $('#a-body').innerHTML = list.length ? list.map((a) => `<tr class="clickable" data-href="#/actions/${a.id}">
      <td class="faint num">${a.id}</td><td><a href="#/actions/${a.id}"><strong>${esc(a.name)}</strong></a></td>
      <td><span class="tag">${esc(KIND_LABEL[a.kind] || a.kind)}</span></td><td class="faint">${esc(a.target)}</td>
      <td class="faint nowrap">${ago(a.created_at)}<div style="font-size:12px">${esc(a.created_by)}</div></td>
      <td>${progressBar(a.counts, a.total)}<div class="faint" style="font-size:12px;margin-top:3px">${esc(progressText(a))}</div></td></tr>`).join('')
      : '<tr><td colspan="6"><div class="empty"><strong>No actions yet</strong>Deploy patches from the Patching page or an endpoint.</div></td></tr>';
  }, 5000);
}

function viewAction(el, id) {
  el.innerHTML = '<div class="muted">Loading…</div>';
  let mounted = false, filter = '';
  return poller(async () => {
    const { action: a, jobs } = await get(`/api/actions/${id}`);
    if (!mounted) {
      el.innerHTML = `<div class="crumb"><a href="#/actions">Actions</a> / #${a.id}</div>
        <div class="page-head"><h1>${esc(a.name)}</h1><span class="tag">${esc(KIND_LABEL[a.kind] || a.kind)}</span><span class="spacer"></span>
          <button class="btn btn-danger" id="a-cancel" type="button">Cancel remaining jobs</button></div>
        <div class="grid g3" style="margin-bottom:16px">
          <div class="card"><h2>Details</h2><dl class="kv" id="a-kv"></dl></div>
          <div class="card" style="grid-column:span 2"><h2>Progress</h2><div id="a-prog"></div></div></div>
        <div class="toolbar"><div class="seg" id="a-filter">${['', 'failed', 'running', 'queued', ...(a.params?.rollout ? ['pending'] : []), 'succeeded'].map((s) => `<button type="button" data-f="${s}" class="${s === filter ? 'on' : ''}">${s ? esc(STATUS_LABEL[s] || titleCase(s)) : 'All'}</button>`).join('')}</div></div>
        <div class="table-wrap"><table><thead><tr><th>Endpoint</th><th>Status</th><th>Started</th><th>Finished</th><th></th></tr></thead><tbody id="a-jobs"></tbody></table></div>`;
      mounted = true;
      $('#a-cancel').addEventListener('click', async () => {
        if (!(await confirmModal('Cancel action', 'Cancel all jobs that have not started yet? Running jobs will finish.', 'Cancel jobs', true))) return;
        const r = await post(`/api/actions/${id}/cancel`);
        toast(`${r.cancelled} job(s) cancelled`, 'ok');
      });
      $('#a-filter').addEventListener('click', (e) => {
        const b = e.target.closest('[data-f]');
        if (!b) return;
        filter = b.dataset.f;
        $$('#a-filter button').forEach((x) => x.classList.toggle('on', x === b));
        drawJobs(lastJobs);
      });
    }
    const p = a.params || {};
    const details = [['Created', `${fmtTime(a.created_at)} by ${a.created_by}`], ['Target', a.target]];
    if (a.not_before) details.push(['Scheduled for', fmtTime(a.not_before)]);
    details.push(['Expires', fmtTime(a.expires_at)]);
    if (a.kind === 'patch') {
      details.push(['Mode', { all: 'All updates', security: 'Security updates', selected: 'Selected updates' }[p.mode] || p.mode]);
      details.push(['Reboot', (p.reboot || 'never').replace('_', ' ')]);
      if (p.packages?.length) details.push(['Updates', p.packages.join(', ')]);
    }
    const ro = p.rollout;
    if (ro) details.push(['Rollout', `Waves of ${ro.batch_size}, halt after ${ro.max_failures} failure${ro.max_failures === 1 ? '' : 's'}`]);
    $('#a-kv').innerHTML = details.map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join('');
    const c = a.counts;
    let wave = '';
    if (ro) {
      const waves = Math.ceil(a.total / ro.batch_size);
      const released = a.total - (c.pending || 0) - (a.note ? (c.cancelled || 0) : 0);
      const active = (c.queued || 0) + (c.running || 0);
      wave = a.note ? '' : (c.pending || active)
        ? `<div class="muted" style="margin-top:10px">Wave ${Math.max(1, Math.ceil(released / ro.batch_size))} of ${waves}${c.pending ? ` · ${c.pending} endpoint${c.pending === 1 ? '' : 's'} waiting for a later wave` : ''}. The next wave starts when this one is back on the new build.</div>`
        : '<div class="muted" style="margin-top:10px">Rollout complete.</div>';
    }
    $('#a-prog').innerHTML = `${a.note ? `<div class="callout" style="margin-bottom:12px"><strong>${esc(a.note)}</strong> Check the failed jobs' output, then start a new update for the remaining endpoints.</div>` : ''}${progressBar(c, a.total)}${wave}
      <div class="stat-row" style="margin-top:16px">${['succeeded', 'failed', 'running', 'queued', ...(ro ? ['pending'] : []), 'expired', 'cancelled'].map((s) => `<div class="stat"><div class="label">${statusPill(s)}</div><div class="value">${c[s] || 0}</div></div>`).join('')}</div>`;
    $('#a-cancel').hidden = !c.queued && !c.pending;
    lastJobs = jobs;
    drawJobs(jobs);
  }, 3000);

  var lastJobs;
  function drawJobs(jobs) {
    const rows = jobs.filter((j) => !filter || j.status === filter);
    $('#a-jobs').innerHTML = rows.length ? rows.map((j) => `<tr>
      <td><a href="#/endpoints/${esc(j.endpoint_id)}">${esc(j.hostname)}</a>${j.params?.packages ? `<div class="faint" style="font-size:12px">${esc(j.params.packages.slice(0, 6).join(', '))}${j.params.packages.length > 6 ? '…' : ''}</div>` : ''}</td>
      <td>${statusPill(j.status)}</td><td class="faint nowrap">${j.started_at ? fmtTime(j.started_at) : '–'}</td><td class="faint nowrap">${j.finished_at ? fmtTime(j.finished_at) : '–'}</td>
      <td class="right"><button class="btn btn-sm" data-job="${j.id}" type="button">Output</button></td></tr>`).join('')
      : '<tr><td colspan="5"><div class="empty">No jobs in this state.</div></td></tr>';
  }
}

// ---------------------------------------------------------------- settings
function viewSettings(el) {
  el.innerHTML = `<div class="page-head"><h1>Settings</h1></div><div class="stack" id="s-body"><div class="muted">Loading…</div></div>`;
  const draw = (s) => {
    $('#s-body').innerHTML = `
      <div class="card"><h2>Deploy the agent</h2>
        <p class="muted" style="margin-top:0">Run one of these on the machine you want to manage. The agent installs as a service (systemd, OpenRC or Windows Service), enrolls, and appears under Endpoints within seconds.</p>
        ${s.agents.length ? '' : `<div class="callout" style="margin-bottom:12px">No agent binaries found in <code>${esc(s.agents_dir)}</code>. Build them with <code>make agents</code> (or set <code>--agents-dir</code>) before running the installers.</div>`}
        <div class="stack" style="gap:12px">
          <label>Linux — apt, dnf or Alpine (run as root)<div class="copy-field"><code>${esc(s.install.linux)}</code>${copyButton(s.install.linux)}</div></label>
          <label>Linux without curl, e.g. minimal Alpine (as root)<div class="copy-field"><code>${esc(s.install.linux_wget)}</code>${copyButton(s.install.linux_wget)}</div></label>
          <label>Windows — elevated PowerShell<div class="copy-field"><code>${esc(s.install.windows)}</code>${copyButton(s.install.windows)}</div></label>
        </div>
        ${s.outdated_agents ? `<div class="callout" style="margin:12px 0;display:flex;align-items:center;gap:12px"><span><strong>${s.outdated_agents} endpoint${s.outdated_agents === 1 ? '' : 's'}</strong> run${s.outdated_agents === 1 ? 's' : ''} a different agent build than this server distributes.</span><span class="spacer" style="flex:1"></span><button class="btn btn-sm btn-primary" id="s-upd-agents" type="button">Update agents…</button></div>` : ''}
        <p class="faint" style="font-size:12.5px;margin-bottom:0">Available binaries: ${s.agents.length ? s.agents.map((a) => `<a href="/download/${esc(a)}">${esc(a)}</a>`).join(', ') : 'none'} · Server URL: <code>${esc(s.server_url)}</code> (override with <code>--public-url</code>)</p>
      </div>
      <div class="card"><h2>Enrollment token</h2>
        <p class="muted" style="margin-top:0">Agents present this token once to enroll, then receive their own credential. Rotating it stops new enrollments with the old token; enrolled agents are unaffected.</p>
        <div class="copy-field" style="max-width:560px"><code>${esc(s.enroll_token)}</code>${copyButton(s.enroll_token)}<button class="btn btn-danger" id="s-rotate" type="button">Rotate</button></div>
      </div>
      <div class="card"><h2>Change admin password</h2>
        <form id="s-pw" class="grid g3" style="max-width:720px;align-items:end">
          <label>Current password<input type="password" name="current" autocomplete="current-password" required></label>
          <label>New password<input type="password" name="new" autocomplete="new-password" minlength="8" required></label>
          <button class="btn btn-primary" type="submit">Update password</button>
        </form><div class="form-error" id="s-pw-err"></div>
      </div>`;
    $('#s-upd-agents')?.addEventListener('click', () => agentUpdateModal({ target: 'All endpoints', filter: {}, count: s.outdated_agents }));
    $('#s-rotate').addEventListener('click', async () => {
      if (!(await confirmModal('Rotate enrollment token', 'Installers using the current token will stop working.', 'Rotate', true))) return;
      draw(await post('/api/settings/rotate-enroll-token'));
      toast('Enrollment token rotated', 'ok');
    });
    $('#s-pw').addEventListener('submit', async (e) => {
      e.preventDefault();
      const f = new FormData(e.target);
      try {
        await post('/api/settings/password', { current: f.get('current'), new: f.get('new') });
        e.target.reset(); $('#s-pw-err').textContent = ''; toast('Password updated', 'ok');
      } catch (err) { $('#s-pw-err').textContent = err.message; }
    });
  };
  get('/api/settings').then(draw).catch((e) => { $('#s-body').textContent = e.message; });
}

// ---------------------------------------------------------------- boot
function showLogin() {
  if (current && current.cleanup) current.cleanup();
  current = null;
  $('#shell').hidden = true;
  $('#login').hidden = false;
  $('#login input[name=password]').focus();
}
async function showApp() {
  $('#login').hidden = true;
  $('#shell').hidden = false;
  route();
}

$('#login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  try {
    await api('POST', '/api/login', { username: f.get('username'), password: f.get('password') });
    $('#login-error').textContent = '';
    e.target.password.value = '';
    showApp();
  } catch (err) { $('#login-error').textContent = err.message; }
});
$('#logout').addEventListener('click', async () => { await post('/api/logout').catch(() => {}); showLogin(); });
$('#theme-toggle').addEventListener('click', () => {
  const dark = getComputedStyle(document.documentElement).colorScheme.includes('dark');
  const next = dark ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  localStorage.setItem('ranium-theme', next);
  route(); // redraw charts with new colors
});
window.addEventListener('hashchange', () => { if (!$('#shell').hidden) route(); });

fetch('/api/me', { credentials: 'same-origin' }).then((r) => (r.ok ? showApp() : showLogin())).catch(showLogin);
