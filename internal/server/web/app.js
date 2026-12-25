// Ranium console — dependency-free SPA.
import { lineChart } from './chart.js';
import { endpointExpander } from './expand.js';
import { softwareViews } from './software.js';
import { vulnViews } from './vulns.js';
import { hardeningViews } from './hardening.js';
import { deviceViews } from './devices.js';

// ---------------------------------------------------------------- utilities
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// Line icons on a 16px grid; .i in style.css sets size and stroke.
const ICONS = {
  check: '<path d="m3.5 8.5 3 3 6-7"/>',
  ok: '<circle cx="8" cy="8" r="6"/><path d="m5.5 8.2 1.8 1.8 3.2-3.6"/>',
  fail: '<circle cx="8" cy="8" r="6"/><path d="m6 6 4 4M10 6l-4 4"/>',
  busy: '<path d="M8 2a6 6 0 1 1-6 6"/>',
  queued: '<circle cx="8" cy="8" r="6"/><path d="M8 4.8V8l2.2 1.4"/>',
  wait: '<circle cx="8" cy="8" r="6"/><path d="M6.5 6v4M9.5 6v4"/>',
  skip: '<circle cx="8" cy="8" r="6"/><path d="M5.5 8h5"/>',
  expired: '<path d="M4.5 2.5h7M4.5 13.5h7M5.5 2.5c0 3 5 4 5 5.5s-5 2.5-5 5.5M10.5 2.5c0 3-5 4-5 5.5s5 2.5 5 5.5"/>',
  shield: '<path d="M8 2 3.5 4v3.5c0 3 2 5.2 4.5 6.5 2.5-1.300 4.5-3.5 4.5-6.5V4z"/>',
  restart: '<path d="M13 8a5 5 0 1 1-1.5-3.5L13 6M13 2.5V6H9.5"/>',
  close: '<path d="m4 4 8 8M12 4l-8 8"/>',
  caret: '<path d="m6 4 4 4-4 4"/>',
  up: '<path d="M8 13V3M4 7l4-4 4 4"/>',
  down: '<path d="M8 3v10M4 9l4 4 4-4"/>',
  refresh: '<path d="M2.5 7a5.6 5.6 0 0 1 10-2.5l1 1.3M13.5 2.5v3.3h-3.3M13.5 9a5.6 5.6 0 0 1-10 2.5l-1-1.3M2.5 13.5v-3.3h3.3"/>',
  tag: '<path d="M2.5 2.5h5l6 6-5 5-6-6zM5.5 5.5v.1"/>',
  more: '<path d="M3.5 8h.1M8 8h.1M12.5 8h.1" stroke-width="2.5"/>',
  info: '<circle cx="8" cy="8" r="6"/><path d="M8 7.5V11M8 5v.1"/>',
  belloff: '<path d="M4.5 6.5c0 3-1.5 4-1.5 5h8M6.3 3.2a3.5 3.5 0 0 1 5.2 3c0 1 .2 1.8.5 2.5M6.8 13.8h2.4M2.5 2.5l11 11"/>',
};
const icon = (name, cls = '') => `<svg class="i ${cls}" viewBox="0 0 16 16" aria-hidden="true">${ICONS[name]}</svg>`;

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
  el.innerHTML = `${icon(kind === 'error' ? 'fail' : kind === 'ok' ? 'ok' : 'info')}<span>${esc(msg)}</span>`;
  $('#toasts').append(el);
  setTimeout(() => el.remove(), kind === 'error' ? 7000 : 4000);
}

const fmtPct = (v) => (v == null ? '–' : `${Math.round(v)}%`);
function fmtBytes(n, digits = 1) {
  if (!n) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  // Rates and chart scales can be below 1.
  const i = Math.max(0, Math.min(u.length - 1, Math.floor(Math.log(n) / Math.log(1024))));
  return `${(n / 1024 ** i).toFixed(i || n < 1 ? digits : 0)} ${u[i]}`;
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
  : `<span class="pill faint" title="Last seen ${esc(fmtTime(e.last_seen))}"><span class="dot"></span>Offline ${esc(ago(e.last_seen))}</span>`);

const offlineAlertsOff = (e) => (e.notify_offline ? '' : `<span class="pill faint alerts-off" title="No notification is sent when this endpoint goes offline or comes back">${icon('belloff')}Offline alerts off</span>`);

function meter(v) {
  const cls = level(v);
  return `<div class="meter ${cls}"><div class="bar"><i style="width:${Math.min(100, Math.max(0, v || 0))}%"></i></div><span class="v">${fmtPct(v)}</span></div>`;
}
// Devices without an agent say what they support and which values they lack.
const isDevice = (e) => !!e.connection_id;
const supports = (e, kind) => !isDevice(e) || (e.info.supports || []).includes(kind);
const lacks = (e, key) => (e.metrics?.lacks || []).includes(key);
const OS_NAMES = { linux: 'Linux', windows: 'Windows', routeros: 'MikroTik', unifi: 'UniFi', network: 'SNMP' };
const osName = (os) => OS_NAMES[os] || titleCase(os);
const maxDisk = (m) => Math.max(0, ...((m && m.disks) || []).map((d) => d.percent));

const SEV = { critical: 'critical', important: 'serious', moderate: 'warning', low: '' };
function sevBadge(sev, security) {
  const known = sev && sev !== 'unspecified';
  if (!known && !security) return '<span class="faint">–</span>';
  // Two fixed columns, so the security marks line up whatever the severity.
  return `<span class="sev">${known ? `<span class="badge ${SEV[sev] || ''}">${esc(titleCase(sev))}</span>` : '<span></span>'}${security ? `<span class="sec-mark">${icon('shield')}Security</span>` : ''}</span>`;
}

const STATUS_ICO = { succeeded: 'ok', failed: 'fail', running: 'busy', queued: 'queued', pending: 'wait', cancelled: 'skip', expired: 'expired' };
const STATUS_LABEL = { pending: 'Waiting' }; // pending = held for a later rollout wave
const statusPill = (s) => `<span class="status ${esc(s)}">${STATUS_ICO[s] ? icon(STATUS_ICO[s], s === 'running' ? 'spin' : '') : ''}${esc(STATUS_LABEL[s] || titleCase(s))}</span>`;
const statHTML = (l, v) => `<div class="stat"><div class="label">${l}</div><div class="value">${v}</div></div>`;
const kpiHTML = ({ label, value, foot = '', href, tone = '', cls = '' }) => {
  const tag = href ? 'a' : 'div';
  return `<${tag} class="kpi ${tone} ${cls}"${href ? ` href="${href}"` : ''}><div class="value">${value}</div><div class="label">${label}</div>${foot ? `<div class="foot">${foot}</div>` : ''}</${tag}>`;
};
const sortMark = (dir) => icon(dir < 0 ? 'down' : 'up');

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
  return bits.join(', ');
}
const KIND_LABEL = { patch: 'Patch', scan: 'Scan', reboot: 'Reboot', sensor: 'Question', update_agent: 'Agent update', hardening: 'Configuration check' };

function copyButton(text) {
  return `<button class="btn" data-copy="${esc(text)}" type="button">Copy</button>`;
}
document.addEventListener('click', (ev) => {
  const b = ev.target.closest('[data-copy]');
  if (!b) return;
  navigator.clipboard.writeText(b.dataset.copy).then(() => toast('Copied to clipboard', 'ok'), () => toast('Copy failed', 'error'));
});

// Dropdown: a .menu-wrap holding its toggle button followed by a .menu.
function initMenu(wrap) {
  const btn = $('button', wrap), menu = $('.menu', wrap);
  const items = () => $$('[role=menuitem]', menu).filter((b) => !b.hidden);
  const outside = (e) => { if (!wrap.contains(e.target)) toggle(false); };
  const toggle = (open) => {
    menu.hidden = !open;
    btn.setAttribute('aria-expanded', open);
    document[open ? 'addEventListener' : 'removeEventListener']('pointerdown', outside);
  };
  btn.addEventListener('click', () => { toggle(menu.hidden); if (!menu.hidden) items()[0].focus(); });
  menu.addEventListener('click', () => { toggle(false); btn.focus(); });
  wrap.addEventListener('focusout', (e) => { if (e.relatedTarget && !wrap.contains(e.relatedTarget)) toggle(false); });
  wrap.addEventListener('keydown', (e) => {
    if (menu.hidden) return;
    const all = items(), at = all.indexOf(document.activeElement);
    const next = { ArrowDown: (at + 1) % all.length, ArrowUp: (at - 1 + all.length) % all.length, Home: 0, End: all.length - 1 }[e.key];
    if (next !== undefined) { e.preventDefault(); all[next].focus(); }
    if (e.key === 'Escape') { toggle(false); btn.focus(); }
  });
  return () => document.removeEventListener('pointerdown', outside);
}

// ---------------------------------------------------------------- modal
function modal({ title, body, foot = '', wide = false, onMount }) {
  const root = $('#modal-root');
  root.innerHTML = `<div class="modal-backdrop"><div class="modal ${wide ? 'wide' : ''}" role="dialog" aria-modal="true">
    <div class="modal-head"><h2>${esc(title)}</h2><button class="btn btn-ghost btn-sm" data-close type="button" aria-label="Close">${icon('close')}</button></div>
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
          $('.job-meta', el).innerHTML = `${statusPill(j.status)} &nbsp; <strong style="color:var(--text)">${esc(j.action_name)}</strong> on <a href="#/endpoints/${esc(j.endpoint_id)}">${esc(j.hostname)}</a>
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

// A toast that follows a dispatched action: it stays up until every job has
// reached a final status, shows the outcome briefly, then goes away.
const trackers = new Set(); // dismiss functions of the toasts on screen
function trackAction(action, extra = '') {
  const el = document.createElement('div');
  el.className = 'toast';
  el.innerHTML = `<span class="toast-ico">${icon('busy', 'spin')}</span><span class="toast-msg"><a href="#/actions/${action.id}">${esc(action.name)}</a>${esc(extra)}<span class="faint small"></span></span>
    <button class="btn btn-ghost btn-sm" type="button" aria-label="Dismiss">${icon('close')}</button>`;
  const text = $('.small', el);
  let stop = () => {}, timer, gone = false;
  const dismiss = () => { gone = true; stop(); clearTimeout(timer); el.remove(); trackers.delete(dismiss); };
  const show = (a, jobs = []) => {
    const checking = jobs.filter(isChecking).length;
    const c = a.counts || {}, msg = progressText(a) + (checking ? `, checking ${checking}` : '');
    if (text.textContent !== msg) text.textContent = msg; // announced by aria-live, so only on change
    if (c.pending || c.queued || c.running || checking) return;
    stop();
    const bad = c.failed || c.expired, kind = bad ? 'error' : c.cancelled ? '' : 'ok';
    if (kind) el.classList.add(kind);
    $('.toast-ico', el).innerHTML = icon(bad ? 'fail' : c.cancelled ? 'skip' : 'ok');
    timer = setTimeout(dismiss, bad ? 7000 : 4000);
  };
  $('button', el).addEventListener('click', dismiss);
  trackers.add(dismiss);
  show(action);
  $('#toasts').append(el);
  stop = poller(async () => {
    try {
      const { action: a, jobs } = await get(`/api/actions/${action.id}`);
      if (!gone) show(a, jobs);
    } catch (e) {
      // Ride out network trouble; give up only if the action no longer exists.
      if (e instanceof ApiError && e.message === 'action not found') dismiss();
      else throw e;
    }
  }, 2000);
}

// Create-action flow shared by endpoints, endpoint detail and patching views.
async function createAction(req, { quiet = false } = {}) {
  try {
    const r = await post('/api/actions', req);
    if (!quiet) {
      const why = req.kind === 'update_agent' ? 'already up to date' : req.kind === 'hardening' ? 'the agent needs updating' : req.kind !== 'patch' ? 'not possible on them' : 'nothing to install';
      const extra = (r.skipped ? ` (${r.skipped} endpoint(s) skipped: ${why})` : '') + leftOutText(r.action.left_out);
      if (r.action.not_before > Date.now() / 1000) toast(`Action #${r.action.id} scheduled for ${fmtTime(r.action.not_before)} on ${r.action.total} endpoint(s)${extra}`, 'ok');
      else trackAction(r.action, extra);
    }
    return r.action;
  } catch (e) { toast(e.message, 'error'); return null; }
}

// ---------------------------------------------------------------- schedules
// "When" controls shared by the deploy, agent update and schedule dialogs.
const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const WEEK_ORDER = [1, 2, 3, 4, 5, 6, 0]; // Monday first
const WEEKS = ['', 'First', 'Second', 'Third', 'Fourth', 'Last'];
const WINDOWS = [[60, '1 hour'], [120, '2 hours'], [240, '4 hours'], [480, '8 hours'], [1440, '24 hours'], [4320, '3 days'], [10080, '7 days']];
const REBOOTS = [['never', 'Never reboot'], ['if_required', 'Reboot if required'], ['always', 'Always reboot']];
const localTZ = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
const optionsHTML = (pairs, cur) => pairs.map(([v, l]) => `<option value="${esc(v)}" ${String(v) === String(cur) ? 'selected' : ''}>${esc(l)}</option>`).join('');

function whenText(s) {
  if (s.freq === 'once') return `Once, ${fmtTime(s.at)}`;
  const tz = s.tz === localTZ ? '' : ` (${s.tz})`;
  const names = WEEK_ORDER.filter((d) => s.days.includes(d)).map((d) => DAYS[d]);
  if (s.freq === 'monthly') return `${WEEKS[s.week]} ${names.join(', ')} of the month at ${s.time}${tz}`;
  const days = names.length === 7 ? 'Every day' : names.length === 5 && !s.days.includes(0) && !s.days.includes(6) ? 'Weekdays' : `Every ${names.join(', ')}`;
  return `${days} at ${s.time}${tz}`;
}

function whenHTML({ now = false, repeat = true, value = {} }) {
  const freq = value.freq || (now ? 'now' : 'weekly');
  const days = value.days || [0];
  const tz = value.tz || localTZ;
  const window = value.window_minutes || 240;
  const windows = WINDOWS.some(([m]) => m === window) ? WINDOWS : [...WINDOWS, [window, `${window} minutes`]].sort((a, b) => a[0] - b[0]);
  // datetime-local takes local time without a zone.
  const at = value.at ? new Date(value.at * 1000 - new Date(value.at * 1000).getTimezoneOffset() * 60000).toISOString().slice(0, 16) : '';
  const time = `<label>Time<input type="time" name="time" value="${esc(value.time || '02:00')}" required><span class="faint" style="font-weight:400">${esc(tz)}</span></label>`;
  return `<div class="when" data-tz="${esc(tz)}">
    <label>Start<select name="freq">${optionsHTML([...(now ? [['now', 'Now']] : []), ['once', 'Once, at a later time'], ...(repeat ? [['weekly', 'Automatically, every week'], ['monthly', 'Automatically, every month']] : [])], freq)}</select></label>
    <div data-when="once"><label>Date and time<input type="datetime-local" name="at" value="${at}"></label></div>
    <div data-when="weekly"><div class="field-label">Days</div><div class="days">${WEEK_ORDER.map((d) => `<label class="inline"><input type="checkbox" name="day" value="${d}" ${days.includes(d) ? 'checked' : ''}>${DAYS[d].slice(0, 3)}</label>`).join('')}</div></div>
    <div data-when="monthly" class="grid g2"><label>Week<select name="week">${optionsHTML([1, 2, 3, 4, 5].map((n) => [n, WEEKS[n]]), value.week || 2)}</select></label>
      <label>Day<select name="mday">${optionsHTML(WEEK_ORDER.map((d) => [d, DAYS[d]]), days[0])}</select></label></div>
    <div data-when="later" class="grid g2"><div data-when="repeat">${time}</div>
      <label>Start window<select name="window">${optionsHTML(windows, window)}</select><span class="faint" style="font-weight:400">Endpoints offline for this long are skipped</span></label></div>
  </div>`;
}

// Wires up whenHTML; the returned function reads it: null for "now".
function initWhen(el, onChange = () => {}) {
  const f = (n) => $(`[name=${n}]`, el);
  const sync = () => {
    const v = f('freq').value;
    const show = { once: v === 'once', weekly: v === 'weekly', monthly: v === 'monthly', later: v !== 'now', repeat: v === 'weekly' || v === 'monthly' };
    $$('[data-when]', el).forEach((x) => { x.hidden = !show[x.dataset.when]; });
    onChange(v);
  };
  f('freq').addEventListener('change', sync);
  sync();
  return () => {
    const freq = f('freq').value;
    if (freq === 'now') return null;
    const base = { freq, window_minutes: +f('window').value };
    if (freq === 'once') return { ...base, at: f('at').value ? Math.floor(new Date(f('at').value).getTime() / 1000) : 0 };
    const days = freq === 'monthly' ? [+f('mday').value] : $$('[name=day]:checked', el).map((x) => +x.value);
    return { ...base, days, week: freq === 'monthly' ? +f('week').value : 0, time: f('time').value, tz: $('.when', el).dataset.tz };
  };
}

// Creates the schedule, or replaces the one with this id. Throws on error.
async function saveSchedule(req, id) {
  const s = id ? await api('PUT', `/api/schedules/${id}`, req) : await post('/api/schedules', req);
  toast(s.enabled ? `${s.name}: next run ${fmtTime(s.next_run)}` : `${s.name} saved; it is turned off`, 'ok');
  return s;
}

// Starts an action now, or schedules it, from a dialog holding whenHTML.
async function startOrSchedule(el, close, when, req) {
  if (!when) {
    const a = await createAction(req);
    if (a) { close(); location.hash = `#/actions/${a.id}`; }
    return;
  }
  try {
    await saveSchedule({ ...req, ...when });
    close(); location.hash = '#/schedules';
  } catch (e) { $('.form-error', el).textContent = e.message; }
}

// "Rollout" controls shared by the deploy and schedule dialogs (patches only;
// agent updates have their own, simpler ones).
const SOAKS = [[0, 'No wait'], [15, '15 minutes'], [30, '30 minutes'], [60, '1 hour'], [120, '2 hours'], [240, '4 hours'], [480, '8 hours'], [1440, '24 hours']];
const soakText = (m) => (SOAKS.find(([v]) => v === m) || [0, `${m} minutes`])[1];
function patchWavesHTML({ value: ro, count }) {
  const hint = (t) => `<span class="faint" style="font-weight:400">${t}</span>`;
  const soak = ro?.soak_minutes || 0;
  const soaks = SOAKS.some(([m]) => m === soak) ? SOAKS : [...SOAKS, [soak, soakText(soak)]].sort((a, b) => a[0] - b[0]);
  return `<label>Rollout<select name="rollout">${optionsHTML([['all', 'All endpoints at once'], ['waves', 'In waves, with health checks']], ro ? 'waves' : 'all')}</select></label>
    <div class="waves" data-waves>
      <div class="grid g2"><label>Endpoints per wave<input type="number" name="wave-size" min="1" value="${ro ? ro.batch_size : count ? Math.min(10, Math.ceil(count / 10)) : 5}"></label>
        <label>Halt after this many failures<input type="number" name="wave-fails" min="1" value="${ro ? ro.max_failures : 1}">${hint('Remaining endpoints are not patched')}</label></div>
      <div class="grid g2"><label>Canary tag (optional)<input name="wave-canary" maxlength="40" value="${esc(ro?.canary_tag || '')}" placeholder="e.g. canary">${hint('Endpoints with this tag go first, all at once')}</label>
        <label>Wait between waves<select name="wave-soak">${optionsHTML(soaks, soak)}</select>${hint('Starts once the wave is healthy')}</label></div>
      <label>Services that must be running afterwards (optional)<input name="wave-services" value="${esc((ro?.services || []).join(', '))}" placeholder="e.g. nginx, sshd">${hint('An endpoint that does not have one of these counts as failed')}</label>
      <p class="muted" style="margin:0">The next wave starts once every endpoint in this one has checked in again, after its reboot if there was one. Installs only start within the start window (7 days plus the waits if started now). Endpoints not reached by then are left unpatched, and the action says so. Health checks still finish after the window.</p>
    </div>`;
}
// Wires up patchWavesHTML; the returned function reads it: undefined for "all at once".
function initPatchWaves(el) {
  const f = (n) => $(`[name=${n}]`, el);
  const sync = () => { $('[data-waves]', el).hidden = f('rollout').value !== 'waves'; };
  f('rollout').addEventListener('change', sync);
  sync();
  return () => (f('rollout').value !== 'waves' ? undefined : {
    batch_size: Math.floor(+f('wave-size').value) || 0, max_failures: Math.floor(+f('wave-fails').value) || 1,
    canary_tag: f('wave-canary').value.trim(), soak_minutes: +f('wave-soak').value,
    services: f('wave-services').value.split(/[\s,]+/).filter(Boolean),
  });
}

function scheduleModal({ schedule: s, endpoints, onDone }) {
  const p = s?.params || {}, ro = p.rollout;
  const targets = [['{}', 'All endpoints'], ...['linux', 'windows', ...(endpoints.some((e) => e.info.os === 'routeros') ? ['routeros'] : [])].map((os) => [JSON.stringify({ os }), `${osName(os)} endpoints`]),
    ...[...new Set(endpoints.flatMap((e) => e.tags))].sort().map((tag) => [JSON.stringify({ tag }), `Tagged ${tag}`])];
  let target = JSON.stringify(s?.filter || {});
  if (s?.endpoint_ids?.length) {
    target = 'ids';
    targets.push(['ids', scheduleTarget(s, endpoints)]);
  } else if (!targets.some(([v]) => v === target)) targets.push([target, scheduleTarget(s, endpoints)]);
  const modes = [['security', 'Security updates only'], ['all', 'All available updates'], ...(p.mode === 'selected' ? [['selected', `Selected: ${p.packages.length > 3 ? `${p.packages.length} updates` : p.packages.join(', ')}`]] : [])];
  modal({
    title: s ? 'Edit schedule' : 'New schedule',
    body: `
      <div class="grid g2">
        <label>What to do<select name="kind">${optionsHTML([['patch', 'Install updates'], ['update_agent', 'Update Ranium agents']], s?.kind)}</select></label>
        <label>Target<select name="target">${optionsHTML(targets, target)}</select></label>
      </div>
      <div class="grid g2" data-kind="patch">
        <label>Updates<select name="mode">${optionsHTML(modes, p.mode)}</select></label>
        <label>Reboot<select name="reboot">${optionsHTML(REBOOTS, p.reboot || 'if_required')}</select></label>
      </div>
      <div class="waves" data-kind="patch">${patchWavesHTML({ value: s?.kind === 'patch' ? ro : null })}</div>
      <div class="grid g2" data-kind="update_agent">
        <label>Endpoints per wave<input type="number" name="batch" min="0" value="${ro ? ro.batch_size : s ? 0 : 5}"><span class="faint" style="font-weight:400">0 updates all at once</span></label>
        <label>Halt after this many failures<input type="number" name="fails" min="1" value="${ro ? ro.max_failures : 1}"><span class="faint" style="font-weight:400">Applies to waves</span></label>
      </div>
      ${whenHTML({ value: s || {} })}
      <label>Name (optional)<input name="name" maxlength="200" value="${esc(s?.name || '')}" placeholder="e.g. Weekly security updates"></label>
      <p class="muted" style="margin:0">Endpoints and the updates they need are worked out when the schedule runs, so machines added later are included if they match the target. Before installing updates, online endpoints are scanned for new ones. <a href="#/patches">Patch rules</a> are applied when the schedule runs.</p>
      <div class="form-error"></div>`,
    foot: `<button class="btn" data-close type="button">Cancel</button><button class="btn btn-primary" data-go type="button">${s ? 'Save' : 'Create schedule'}</button>`,
    onMount: (el, close) => {
      const f = (n) => $(`[name=${n}]`, el);
      const sync = () => $$('[data-kind]', el).forEach((x) => { x.hidden = x.dataset.kind !== f('kind').value; });
      f('kind').addEventListener('change', sync);
      sync();
      const readWhen = initWhen(el), readWaves = initPatchWaves(el);
      $('[data-go]', el).addEventListener('click', async () => {
        const kind = f('kind').value, mode = f('mode').value, batch = +f('batch').value || 0;
        const params = kind === 'patch'
          ? { mode, reboot: f('reboot').value, packages: mode === 'selected' ? p.packages : undefined, rollout: readWaves() }
          : batch > 0 ? { rollout: { batch_size: batch, max_failures: Math.max(1, +f('fails').value || 1) } } : {};
        const ids = f('target').value === 'ids';
        const when = readWhen();
        // Saving a finished one-off with a new time turns it back on.
        const enabled = !s || s.enabled || (s.freq === 'once' && when.at !== s.at);
        try {
          await saveSchedule({ kind, name: f('name').value, params, endpoint_ids: ids ? s.endpoint_ids : undefined, filter: ids ? {} : JSON.parse(f('target').value), ...when, enabled }, s?.id);
          close(); onDone();
        } catch (e) { $('.form-error', el).textContent = e.message; }
      });
    },
  });
}

function scheduleTarget(s, endpoints) {
  if (s.endpoint_ids?.length) {
    const e = s.endpoint_ids.length === 1 && endpoints.find((x) => x.id === s.endpoint_ids[0]);
    return e ? e.hostname : `${plural(s.endpoint_ids.length, 'selected endpoint')}`;
  }
  const f = s.filter || {};
  const bits = [f.os && `${osName(f.os)} endpoints`, f.tag && `Tagged ${f.tag}`, f.pkg_manager && `Using ${f.pkg_manager}`, f.query && `Matching “${f.query}”`, f.online_only && 'Online'].filter(Boolean);
  return bits.join(', ') || 'All endpoints';
}
function scheduleWhat(s) {
  const p = s.params || {};
  if (s.kind === 'update_agent') return `Agent updates, ${p.rollout ? `in waves of ${p.rollout.batch_size}` : 'all at once'}`;
  const what = { all: 'All updates', security: 'Security updates', selected: (p.packages || []).slice(0, 3).join(', ') + (p.packages?.length > 3 ? ` +${p.packages.length - 3}` : '') }[p.mode];
  return `${what}, ${{ never: 'never reboot', if_required: 'reboot if required', always: 'always reboot' }[p.reboot]}${p.rollout ? `, in waves of ${p.rollout.batch_size}` : ''}`;
}

function viewSchedules(el) {
  let list = [], endpoints = [];
  el.innerHTML = `<div class="band"><div class="page-head"><h1>Schedules</h1><span class="sub">Automatic and future patching and agent updates</span><span class="spacer"></span>
      <button class="btn btn-primary" data-act="new" type="button">New schedule…</button></div></div><div class="body">
    <div class="table-wrap"><table><thead><tr><th>On</th><th>Schedule</th><th class="hide-sm">Target</th><th>When</th><th class="hide-sm">Last run</th><th></th></tr></thead><tbody id="sc-body"></tbody></table></div></div>`;
  const last = (s) => {
    if (!s.last_run) return 'Never';
    return `${s.last_action_id ? `<a class="name" href="#/actions/${s.last_action_id}">${ago(s.last_run)}</a>` : ago(s.last_run)}${s.last_result ? `<div class="small">${esc(s.last_result)}</div>` : ''}`;
  };
  const load = async () => {
    [list, endpoints] = await Promise.all([get('/api/schedules'), get('/api/endpoints')]);
    const body = $('#sc-body', el), state = JSON.stringify(list);
    if (!el.isConnected) return; // left the page while loading
    if (body.contains(document.activeElement) && state === load.drawn) return; // keep keyboard focus
    load.drawn = state;
    body.innerHTML = list.length ? list.map((s) => `<tr>
      <td><input type="checkbox" data-toggle="${s.id}" ${s.enabled ? 'checked' : ''} ${s.freq === 'once' && !s.enabled && s.at <= Date.now() / 1000 ? 'disabled title="This one-off time has passed. Edit it to pick a new one."' : ''} aria-label="${esc(s.name)} is on"></td>
      <td><strong>${esc(s.name)}</strong><div class="faint small">${esc(scheduleWhat(s))}</div></td>
      <td class="muted hide-sm">${esc(scheduleTarget(s, endpoints))}</td>
      <td>${esc(whenText(s))}<div class="faint small">${s.next_run ? (s.freq === 'once' ? ago(s.next_run) : `Next ${esc(fmtTime(s.next_run))}`) : s.freq === 'once' && s.last_run ? 'Finished' : 'Off'}</div></td>
      <td class="faint hide-sm" style="min-width:90px">${last(s)}</td>
      <td class="right nowrap">${s.freq === 'once' ? '' : `<button class="btn btn-sm btn-row" data-run="${s.id}" type="button">Run now</button>`}<button class="btn btn-sm btn-row" data-edit="${s.id}" type="button">Edit</button><button class="btn btn-sm btn-ghost btn-danger" data-del="${s.id}" type="button">Delete</button></td></tr>`).join('')
      : '<tr><td colspan="6"><div class="empty"><strong>Nothing is scheduled</strong>Updates are installed only when you deploy them. Create a schedule to do it automatically, or once at a later time.</div></td></tr>';
  };
  const refresh = () => load().catch((e) => toast(e.message, 'error'));
  const find = (id) => list.find((s) => s.id === +id);
  el.addEventListener('change', async (e) => {
    const s = find(e.target.dataset.toggle);
    if (!s) return;
    try { await saveSchedule({ ...s, enabled: e.target.checked }, s.id); } catch (err) { toast(err.message, 'error'); }
    load.drawn = '';
    refresh();
  });
  el.addEventListener('click', async (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    if (b.dataset.act === 'new') scheduleModal({ endpoints, onDone: refresh });
    if (b.dataset.edit) scheduleModal({ schedule: find(b.dataset.edit), endpoints, onDone: refresh });
    if (b.dataset.run) {
      const s = find(b.dataset.run);
      if (!(await confirmModal('Run now', `Start “${esc(s.name)}” now on ${esc(scheduleTarget(s, endpoints))}? ${esc(scheduleWhat(s))}. ${s.kind === 'patch' ? "This goes by each endpoint's latest scan. " : ''}Its next scheduled run stays as it is.`, 'Run now'))) return;
      try { const { action: a } = await post(`/api/schedules/${s.id}/run`); trackAction(a, leftOutText(a.left_out)); } catch (err) { toast(err.message, 'error'); }
      refresh();
    }
    if (b.dataset.del) {
      const s = find(b.dataset.del);
      if (!(await confirmModal('Delete schedule', `Delete “${esc(s.name)}”? Actions it already started are not affected.`, 'Delete', true))) return;
      try { await api('DELETE', `/api/schedules/${s.id}`); toast('Schedule deleted', 'ok'); } catch (err) { toast(err.message, 'error'); }
      refresh();
    }
  });
  return poller(load, 10000);
}

// ---------------------------------------------------------------- patch rules
// A decision is what the rules say about one update on one endpoint.
const decisionText = (d) => ({
  excluded: `Excluded by the rule “${d.rule}”`,
  held: `Held until ${fmtTime(d.until)} by the rule “${d.rule}”`,
  approved: `Approved, although the rule “${d.rule}” holds it until ${fmtTime(d.until)}`,
}[d.kind] + (d.note ? `. Note: ${d.note}` : ''));
const decisionBadge = (d, n = '') => (d ? `<span class="badge ${d.kind === 'approved' ? 'info' : 'warning'}" title="${esc(decisionText(d))}">${icon({ excluded: 'skip', held: 'wait', approved: 'check' }[d.kind])}${titleCase(d.kind)}${n}</span>` : '');
const blocked = (d) => !!d && d.kind !== 'approved';

const leftOutCount = (l) => (l ? new Set(l.updates.map((u) => u.id)).size : 0);
function leftOutText(l) {
  if (!l) return '';
  const n = leftOutCount(l), old = l.old_agents.length, dev = l.devices?.length;
  const rules = [n && plural(n, 'update'), old && `${plural(old, 'endpoint')} with an old agent`].filter(Boolean).join(' and ');
  return [rules && ` (left out by patch rules: ${rules})`, dev && ` (${plural(dev, 'network device')} left out)`].filter(Boolean).join('');
}
const oldAgentsHTML = (refs) => `<strong>${plural(refs.length, 'endpoint')}</strong> left out because the agent is too old to enforce patch rules: ${refs.slice(0, 10).map((e) => `<a href="#/endpoints/${esc(e.id)}">${esc(e.hostname)}</a>`).join(', ')}${refs.length > 10 ? ` and ${refs.length - 10} more` : ''}. Update the agent, then deploy again.`;
const devicesOutHTML = (l) => `<strong>${plural(l.devices.length, 'network device')}</strong> left out: ${l.devices.slice(0, 10).map((e) => `<a href="#/endpoints/${esc(e.id)}">${esc(e.hostname)}</a>`).join(', ')}${l.devices.length > 10 ? ` and ${l.devices.length - 10} more` : ''}. ${l.no_reboot ? 'Updating them always restarts them, which this deployment doesn\'t allow.' : 'Updating them restarts them and cuts off what is behind them, so they are only included when you select them, or target MikroTik endpoints.'}`;
function leftOutHTML(l, max = 200) {
  return `${l.devices?.length ? `<div class="callout" style="margin-bottom:12px"><span>${devicesOutHTML(l)}</span></div>` : ''}${l.old_agents.length ? `<div class="callout" style="margin-bottom:12px"><span>${oldAgentsHTML(l.old_agents)}</span></div>` : ''}
    ${l.updates.length ? `<div class="table-wrap"><table><thead><tr><th>Update</th><th>Why</th><th class="right">Endpoints</th></tr></thead><tbody>${l.updates.slice(0, max).map((u) => `<tr>
      <td><strong>${esc(u.name)}</strong>${u.version ? ` <span class="mono faint">${esc(u.version)}</span>` : ''}</td><td>${decisionBadge(u)}<div class="faint small">${esc(decisionText(u))}</div></td>
      <td class="right num" title="${esc(u.endpoints.slice(0, 30).map((e) => e.hostname).join(', '))}">${u.endpoints.length}</td></tr>`).join('')}
      ${l.updates.length > max ? `<tr><td colspan="3" class="faint">and ${l.updates.length - max} more</td></tr>` : ''}</tbody></table></div>` : ''}`;
}

function ruleModal({ rule, endpoints, onDone }) {
  const scopes = [['', 'All endpoints'], ['os:linux', 'Linux endpoints'], ['os:windows', 'Windows endpoints'],
    ...(rule?.os === 'routeros' || endpoints.some((e) => e.info.os === 'routeros') ? [['os:routeros', 'MikroTik endpoints']] : []),
    ...[...new Set([...endpoints.flatMap((e) => e.tags), ...(rule?.tag ? [rule.tag] : [])])].sort().map((t) => [`tag:${t}`, `Tagged ${t}`])];
  const scope = rule?.tag ? `tag:${rule.tag}` : rule?.os ? `os:${rule.os}` : '';
  modal({
    title: rule ? 'Edit patch rule' : 'New patch rule',
    body: `
      <div class="radio-cards">
        <label class="radio-card"><input type="radio" name="kind" value="exclude" ${rule?.kind === 'hold' ? '' : 'checked'}><div>Never install<small>Matching updates are left out of every deployment and schedule until you remove the rule.</small></div></label>
        <label class="radio-card"><input type="radio" name="kind" value="hold" ${rule?.kind === 'hold' ? 'checked' : ''}><div>Wait before installing<small>Matching updates are left out until Ranium has known that version for some days. You can approve a version earlier.</small></div></label>
      </div>
      <div class="grid g2">
        <label>Package or KB<input name="pattern" maxlength="100" value="${esc(rule?.pattern || '')}" placeholder="e.g. postgresql* or KB5037771"><span class="faint" style="font-weight:400">* stands for any text; * alone means every update</span></label>
        <label>Applies to<select name="scope">${optionsHTML(scopes, scope)}</select></label>
      </div>
      <div class="grid g2" data-hold>
        <label>Days to wait<input type="number" name="days" min="1" max="365" value="${rule?.days || 7}"><span class="faint" style="font-weight:400">A newer version starts over</span></label>
        <label class="inline"><input type="checkbox" name="exempt" ${!rule || rule.security_exempt ? 'checked' : ''}> Install security updates without waiting</label>
      </div>
      <label>Note (optional)<input name="note" maxlength="500" value="${esc(rule?.note || '')}" placeholder="e.g. Upgraded by the database team"></label>
      <div class="form-error"></div>`,
    foot: `<button class="btn" data-close type="button">Cancel</button><button class="btn btn-primary" data-go type="button">${rule ? 'Save' : 'Create rule'}</button>`,
    onMount: (el, close) => {
      const f = (n) => $(`[name=${n}]`, el);
      const kind = () => $('[name=kind]:checked', el).value;
      const sync = () => { $('[data-hold]', el).hidden = kind() !== 'hold'; };
      el.addEventListener('change', sync);
      sync();
      $('[data-go]', el).addEventListener('click', async () => {
        const [by, value] = f('scope').value.split(/:(.*)/s);
        const body = { kind: kind(), pattern: f('pattern').value, days: +f('days').value || 0, security_exempt: f('exempt').checked, note: f('note').value, ...(by ? { [by]: value } : {}) };
        try {
          await (rule ? api('PUT', `/api/patch-rules/${rule.id}`, body) : post('/api/patch-rules', body));
          close(); toast('Rule saved', 'ok'); onDone();
        } catch (e) { $('.form-error', el).textContent = e.message; }
      });
    },
  });
}

// Approves versions of a held update, or takes the approval back.
async function setApproval(manager, id, name, versions, approve) {
  const v = versions.filter(Boolean).map(esc).join(', ');
  if (approve && !(await confirmModal('Approve update', `Allow <strong>${esc(name)}</strong>${v ? ` ${v}` : ''} to be installed before its hold ends? This applies to every endpoint. A newer version will be held again.`, 'Approve'))) return false;
  try {
    await post(`/api/patch-approvals${approve ? '' : '/revoke'}`, { pkg_manager: manager, id, versions });
    toast(approve ? `${name} approved` : `Approval of ${name} withdrawn`, 'ok');
    return true;
  } catch (e) { toast(e.message, 'error'); return false; }
}

function patchModal({ title, name = '', target, endpointIds, filter, packages, count, router }) {
  const selected = packages && packages.length;
  modal({
    title: title || (selected ? 'Deploy selected updates' : 'Deploy patches'),
    body: `
      <div class="muted">Target: <strong style="color:var(--text)">${esc(target)}</strong>${count != null ? ` <span class="faint">(${count} endpoint${count === 1 ? '' : 's'})</span>` : ''}</div>
      ${router ? '<div class="callout"><span>The router installs the updates and restarts. Everything behind it is offline for a few minutes.</span></div>' : ''}
      ${selected ? `<div><h3>Updates</h3><div class="chips">${packages.slice(0, 40).map((p) => `<span class="chip">${esc(p.label)}</span>`).join('')}${packages.length > 40 ? `<span class="chip">+${packages.length - 40} more</span>` : ''}</div></div>` : router ? '<input type="radio" name="mode" value="all" checked hidden>' : `
      <div><h3>What to install</h3><div class="radio-cards">
        <label class="radio-card"><input type="radio" name="mode" value="security" checked><div>Security updates only<small>Packages flagged by the vendor as security fixes (apt -security pocket, dnf advisories, Windows security/critical). Not available on Alpine.</small></div></label>
        <label class="radio-card"><input type="radio" name="mode" value="all"><div>All available updates<small>Upgrades every package that has a newer version / every applicable Windows update.</small></div></label>
      </div></div>`}
      <div id="pm-rules" aria-live="polite" hidden></div>
      <label${router ? ' hidden' : ''}>Reboot<select name="reboot">${optionsHTML(REBOOTS, 'if_required')}</select></label>
      ${count === 1 ? '' : patchWavesHTML({ count })}
      ${whenHTML({ now: true, repeat: !selected })}
      <label>Action name (optional)<input name="name" value="${esc(name)}" placeholder="e.g. December security rollup"></label>
      <div class="form-error"></div>`,
    foot: '<button class="btn" data-close type="button">Cancel</button><button class="btn btn-primary" data-go type="button">Deploy</button>',
    onMount: (el, close) => {
      const readWhen = initWhen(el, (v) => { $('[data-go]', el).textContent = v === 'now' ? 'Deploy' : 'Schedule'; });
      const readWaves = count === 1 ? () => undefined : initPatchWaves(el);
      const request = () => ({
        kind: 'patch', name: $('input[name=name]', el).value, endpoint_ids: endpointIds, filter,
        params: { mode: selected ? 'selected' : $('input[name=mode]:checked', el).value, reboot: $('select[name=reboot]', el).value, packages: selected ? packages.map((p) => p.id) : undefined, rollout: readWaves() },
      });
      $('[data-go]', el).addEventListener('click', () => startOrSchedule(el, close, readWhen(), request()));
      // Say up front what patch rules will leave out.
      const box = $('#pm-rules', el);
      let asked = 0;
      const preview = async () => {
        const n = ++asked;
        const req = request();
        delete req.params.rollout; // may be half filled in, and doesn't change what is left out
        const r = await post('/api/patches/preview', req).catch(() => ({}));
        if (n !== asked) return;
        box.hidden = !r.left_out && !r.message;
        box.innerHTML = r.left_out ? `<h3>Left out</h3>${leftOutHTML(r.left_out, 5)}` : `<div class="muted">As things stand: ${esc(r.message || '')}.</div>`;
      };
      $$('input[name=mode], select[name=reboot]', el).forEach((x) => x.addEventListener('change', preview));
      preview();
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
      ${whenHTML({ now: true })}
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
      const readWhen = initWhen(el, (v) => { $('[data-go]', el).textContent = v === 'now' ? 'Start update' : 'Schedule'; });
      $('[data-go]', el).addEventListener('click', async () => {
        const waves = $('input[name=mode]:checked', el).value === 'waves';
        const params = waves ? { rollout: { batch_size: Math.max(1, +$('input[name=batch]', el).value || 1), max_failures: Math.max(1, +$('input[name=fails]', el).value || 1) } } : {};
        await startOrSchedule(el, close, readWhen(), { kind: 'update_agent', endpoint_ids: endpointIds, filter, params });
      });
    },
  });
}

async function simpleAction(kind, endpointIds, label) {
  if (kind === 'reboot' && !(await confirmModal('Reboot endpoints', `Reboot ${esc(label)}? Users will be disconnected. Restarting a router or access point also cuts off everything behind it.`, 'Reboot', true))) return null;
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

function offlineAlertsModal(endpoints, onDone) {
  const off = endpoints.filter((e) => !e.notify_offline).length;
  const n = endpoints.length;
  const now = off === 0 ? 'on' : off === n ? 'off' : `off for ${off} of ${n}`;
  modal({
    title: `Offline alerts for ${plural(n, 'endpoint')}`,
    body: `<p class="muted">Currently ${now}. Useful to turn off for machines that go offline all the time, such as laptops.</p><div class="radio-cards">
      <label class="radio-card"><input type="radio" name="alerts" value="off" ${off === n ? '' : 'checked'}><div>Turn off<small>No notification when they go offline or come back. Other notifications are still sent.</small></div></label>
      <label class="radio-card"><input type="radio" name="alerts" value="on" ${off === n ? 'checked' : ''}><div>Turn on<small>Applies from the next time each one goes offline.</small></div></label></div><div class="form-error"></div>`,
    foot: '<button class="btn" data-close type="button">Cancel</button><button class="btn btn-primary" data-go type="button">Save</button>',
    onMount: (el, close) => {
      $('[data-go]', el).addEventListener('click', async () => {
        const on = $('input[name=alerts]:checked', el).value === 'on';
        try {
          await api('PATCH', '/api/endpoints', { endpoint_ids: endpoints.map((e) => e.id), notify_offline: on });
          close(); toast(`Offline alerts turned ${on ? 'on' : 'off'} for ${plural(n, 'endpoint')}`, 'ok'); onDone && onDone();
        } catch (err) { $('.form-error', el).textContent = err.message; }
      });
    },
  });
}

// ---------------------------------------------------------------- router
let current = null; // { cleanup }
// For the lists that open to show their endpoints.
const expander = (...a) => endpointExpander({ $, esc, icon, plural }, ...a);
const { tabs, viewCVEs, viewCVE, mountEndpointCVEs, mountAdvisorySettings } = vulnViews({ $, esc, get, api, post, ago, fmtTime, plural: (...a) => plural(...a), poller, toast, confirmModal, patchModal, expander });
const { viewSoftware, viewSoftwareDetail, mountEndpointSoftware } = softwareViews({ tabs, $, esc, get, ago, fmtTime, plural: (...a) => plural(...a), onlinePill, poller, toast, expander });
const { viewHardening, viewCheck, mountEndpointHardening } = hardeningViews({ $, esc, get, post, ago, fmtTime, plural: (...a) => plural(...a), poller, toast, modal, createAction });
const { addDevice, mountConnections, mountInterfaces } = deviceViews({ $, $$, esc, api, get, post, ago, fmtTime, fmtRate, plural: (...a) => plural(...a), poller, toast, modal, confirmModal, icon, optionsHTML });
const routes = [
  [/^\/?$/, 'dashboard', viewDashboard],
  [/^\/endpoints\/?$/, 'endpoints', viewEndpoints],
  [/^\/endpoints\/([\w-]+)$/, 'endpoints', viewEndpoint],
  [/^\/interact\/?$/, 'interact', viewInteract],
  [/^\/interact\/(\d+)$/, 'interact', viewInteract],
  [/^\/patches\/?$/, 'patches', viewPatches],
  [/^\/software\/?$/, 'software', viewSoftware],
  [/^\/software\/cves$/, 'software', viewCVEs],
  [/^\/cves\/(CVE-[\d-]+)$/, 'software', viewCVE],
  [/^\/software\/([^/]+)\/([^/]+)$/, 'software', viewSoftwareDetail],
  [/^\/hardening\/?$/, 'hardening', viewHardening],
  [/^\/hardening\/([\w-]+)$/, 'hardening', viewCheck],
  [/^\/schedules\/?$/, 'schedules', viewSchedules],
  [/^\/actions\/?$/, 'actions', viewActions],
  [/^\/actions\/(\d+)$/, 'actions', viewAction],
  [/^\/settings\/?$/, 'settings', viewSettings],
];

// Shared cross-view state (e.g. endpoints selected for a question).
const handoff = { questionTargets: null };

function setMenu(open) {
  $('#mast').classList.toggle('open', open);
  $('#menu-toggle').setAttribute('aria-expanded', open);
}
$('#menu-toggle').addEventListener('click', () => setMenu(!$('#mast').classList.contains('open')));

function route() {
  if (current && current.cleanup) current.cleanup();
  current = null;
  $('#modal-root').innerHTML = '';
  $('#tooltip').hidden = true;
  setMenu(false);
  const path = location.hash.replace(/^#/, '').split('?')[0] || '/';
  for (const [re, nav, fn] of routes) {
    const m = path.match(re);
    if (m) {
      $$('.nav').forEach((a) => a.classList.toggle('active', a.dataset.nav === nav));
      // A fresh element each time, so listeners a view puts on it go away with it.
      const old = $('#view'), el = old.cloneNode(false);
      old.replaceWith(el);
      current = { cleanup: fn(el, ...m.slice(1)) };
      window.scrollTo(0, 0);
      return;
    }
  }
  $('#view').innerHTML = '<div class="body empty"><strong>Not found</strong><a href="#/">Back to dashboard</a></div>';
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
// Each strip plots one reading for every endpoint; the strips share one x axis,
// so a machine is the same column in all three.
const STRIPS = [['cpu', 'CPU'], ['mem', 'Memory'], ['disk', 'Fullest disk']];
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const level = (v) => (v >= 90 ? 'crit' : v >= 75 ? 'warn' : '');

function viewDashboard(el) {
  let range = 86400;
  let fleet = [];
  el.innerHTML = `<div class="band"><h1 id="d-title" class="finding">&nbsp;</h1><div class="facts" id="d-facts"></div><div id="d-plate"></div></div>
    <div class="body">
    <section><div class="card-head"><h2>Fleet average</h2><span class="spacer"></span>${rangeSeg(range)}</div>
      <div class="grid g2 roomy">
        <div><div class="chart-title"><strong>CPU</strong><span class="now" id="n-cpu"></span></div><div id="c-cpu"></div></div>
        <div><div class="chart-title"><strong>Memory</strong><span class="now" id="n-mem"></span></div><div id="c-mem"></div></div>
      </div></section>
    <div class="grid main-side roomy">
      <section><div class="card-head"><h2>Recent actions</h2><span class="spacer"></span><a href="#/actions">View all</a></div><div id="d-actions"></div></section>
      <section><div class="card-head"><h2>Operating systems</h2></div><div class="rank" id="d-os"></div></section>
    </div></div>`;

  const plate = $('#d-plate'), tip = $('#tooltip');
  plate.addEventListener('mousemove', (ev) => {
    const col = ev.target.closest('[data-col]');
    $$('.col.on', plate).forEach((c) => c.classList.remove('on'));
    if (!col) { tip.hidden = true; return; }
    const e = fleet[+col.dataset.col];
    if (!e) return;
    $$(`[data-col="${col.dataset.col}"]`, plate).forEach((c) => c.classList.add('on'));
    tip.innerHTML = `<div class="t">${esc(e.hostname)}</div>${e.online ? STRIPS.map(([k, l]) => `<div class="r"><span>${l}</span><b>${fmtPct(e.v[k])}</b></div>`).join('') : `Offline, last seen ${esc(ago(e.last_seen))}`}`;
    tip.hidden = false;
    tip.style.left = `${Math.min(window.innerWidth - tip.offsetWidth - 8, ev.clientX + 14)}px`;
    tip.style.top = `${ev.clientY + 16}px`;
  });
  plate.addEventListener('mouseleave', () => { tip.hidden = true; $$('.col.on', plate).forEach((c) => c.classList.remove('on')); });

  const drawPlate = () => {
    const strip = ([k, label], row) => {
      const top = fleet.filter((e) => e.online).sort((a, b) => b.v[k] - a.v[k]).slice(0, 3);
      return `<div class="strip-row"><div class="strip-name">${label}</div>
        <div class="cols">${fleet.map((e, i) => `<a class="col" data-col="${i}" href="#/endpoints/${esc(e.id)}" ${row ? 'tabindex="-1" aria-hidden="true"' : `aria-label="${esc(e.hostname)}${e.online ? `: ${STRIPS.map(([x, l]) => `${l} ${fmtPct(e.v[x])}`).join(', ')}` : ', offline'}"`}>${e.online ? `<i class="${level(e.v[k])}" style="height:${Math.max(1, Math.min(100, e.v[k]))}%"></i>` : '<i class="off"></i>'}</a>`).join('')}</div>
        <div class="peaks">${top.map((e) => `<a href="#/endpoints/${esc(e.id)}"><span>${esc(e.hostname)}</span><b class="${level(e.v[k])}">${fmtPct(e.v[k])}</b></a>`).join('')}</div></div>`;
    };
    plate.innerHTML = `<div class="plate">${STRIPS.map(strip).join('')}${fleet.length <= 40 ? `<div class="strip-row axis" aria-hidden="true"><div></div><div class="cols">${fleet.map((e) => `<span class="${e.online ? '' : 'off'}">${esc(e.hostname)}</span>`).join('')}</div><div></div></div>` : ''}</div>`;
  };

  $('.seg', el).addEventListener('click', (e) => {
    const b = e.target.closest('[data-range]');
    if (!b) return;
    range = +b.dataset.range;
    $$('.seg button', el).forEach((x) => x.classList.toggle('on', x === b));
    loadCharts();
  });

  const loadSummary = async () => {
    const [s, eps] = await Promise.all([get('/api/summary'), get('/api/endpoints')]);
    fleet = eps.map((e) => ({ ...e, v: { cpu: e.metrics?.cpu_percent || 0, mem: e.metrics?.mem_percent || 0, disk: maxDisk(e.metrics) } }))
      .sort((a, b) => a.hostname.localeCompare(b.hostname));
    if (!s.total) {
      $('#d-title').textContent = 'No endpoints yet';
      $('#d-facts').innerHTML = '<span>Install the agent on a machine to start monitoring it.</span><a href="#/settings">Get the install command</a>';
      plate.innerHTML = '';
    } else {
      $('#d-title').textContent = s.security_updates
        ? `${plural(s.security_updates, 'security update')} waiting on ${plural(s.needs_security, 'endpoint')}`
        : s.needs_updates ? `No security updates waiting; ${plural(s.needs_updates, 'endpoint')} can be patched` : 'Every endpoint is up to date';
      const bad = s.scan_errors + s.stale_scans;
      const fact = (href, big, text, tone = '') => `<a href="${href}" class="${tone}"><b>${big}</b> ${text}</a>`;
      $('#d-facts').innerHTML = fact('#/endpoints', `${s.online} of ${s.total}`, 'online')
        + fact('#/patches', s.total_updates, `${s.total_updates === 1 ? 'update' : 'updates'} on ${plural(s.needs_updates, 'endpoint')}`)
        + fact('#/endpoints?filter=reboot', s.reboot_required, 'waiting to reboot')
        + (s.misconfigured ? fact('#/hardening', s.misconfigured, `${s.misconfigured === 1 ? 'endpoint' : 'endpoints'} with a risky configuration`, 'alert') : '')
        + (s.server_update ? fact('#/settings', esc(s.server_update), 'server update available') : '')
        + fact('#/endpoints', bad, bad ? `scan ${bad === 1 ? 'problem' : 'problems'} (${s.scan_errors} failed, ${s.stale_scans} older than 24h)` : 'scan problems', bad ? 'alert' : '');
      if (!plate.contains(document.activeElement)) drawPlate();
    }
    const maxOS = Math.max(1, ...s.platforms.map((p) => p.count));
    $('#d-os').innerHTML = s.platforms.length ? s.platforms.map((p) => `<div class="hbar"><span>${esc(p.name)}</span><div class="track"><i style="width:${(p.count / maxOS) * 100}%"></i></div><span class="n">${p.count}</span></div>`).join('')
      : '<div class="faint">No data</div>';
    $('#d-actions').innerHTML = s.recent_actions.length ? `<div class="table-wrap"><table><tbody>${s.recent_actions.map((a) => `
      <tr class="clickable" data-href="#/actions/${a.id}"><td><strong>${esc(a.name)}</strong><div class="faint small">${esc(a.target)}, ${ago(a.created_at)}</div></td>
      <td style="width:40%">${progressBar(a.counts, a.total)}<div class="faint small">${esc(progressText(a))}</div></td></tr>`).join('')}</tbody></table></div>`
      : '<div class="faint">No actions yet</div>';
  };
  const loadCharts = async () => {
    const last = (pts, k) => (pts.length ? fmtPct(pts[pts.length - 1][k]) : '');
    const m = await get(`/api/fleet/metrics?range=${range}`);
    $('#n-cpu').textContent = last(m.points, 'cpu');
    $('#n-mem').textContent = last(m.points, 'mem');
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
  el.innerHTML = `<div class="band"><div class="page-head"><h1>Endpoints</h1><span class="sub" id="e-count"></span><span class="spacer"></span><button class="btn" id="e-add" type="button">Add network device…</button></div></div>
    <div class="body"><div class="toolbar">
      <input class="search" type="search" placeholder="Search hostname, IP, OS…" id="f-q">
      <select id="f-status"><option value="">All statuses</option><option value="online">Online</option><option value="offline">Offline</option><option value="updates">Needs updates</option><option value="security">Needs security updates</option><option value="reboot">Reboot pending</option><option value="agent">Agent update available</option><option value="alerts-off">Offline alerts off</option></select>
      <select id="f-os"><option value="">All OS</option></select>
      <select id="f-pm"><option value="">All package managers</option><option>apt</option><option>dnf</option><option>apk</option><option>windows</option><option>routeros</option></select>
      <select id="f-tag"><option value="">All tags</option></select>
    </div>
    <div class="selbar" id="selbar" hidden>
      <strong id="sel-n"></strong>
      <button class="btn btn-sm btn-primary" data-act="patch" type="button">Deploy patches…</button>
      <button class="btn btn-sm" data-act="scan" type="button">Scan for updates</button>
      <button class="btn btn-sm" data-act="ask" type="button">Ask a question…</button>
      <button class="btn btn-sm" data-act="tag" type="button">Tag…</button>
      <button class="btn btn-sm" data-act="offline_alerts" type="button">Offline alerts…</button>
      <button class="btn btn-sm" data-act="update_agent" type="button">Update agent…</button>
      <button class="btn btn-sm btn-danger" data-act="reboot" type="button">Reboot…</button>
      <button class="btn btn-sm btn-ghost" data-act="clear" type="button" aria-label="Clear selection" title="Clear selection">${icon('close')}</button>
    </div>
    <div class="table-wrap"><table>
      <thead><tr><th class="check"><input type="checkbox" id="sel-all" aria-label="Select all"></th>
        <th class="sortable" data-sort="hostname">Hostname</th><th class="sortable" data-sort="status">Status</th><th class="sortable hide-sm" data-sort="os">Operating system</th><th class="hide-md">IP address</th>
        <th class="sortable hide-sm" data-sort="cpu">CPU</th><th class="sortable hide-sm" data-sort="mem">Memory</th><th class="sortable hide-sm" data-sort="disk">Disk</th>
        <th class="sortable" data-sort="updates">Updates</th></tr></thead>
      <tbody id="e-body"></tbody></table></div></div>`;
  $('#f-status').value = st.status;
  $('#e-add').addEventListener('click', () => addDevice());

  const filtered = () => {
    const q = st.q.toLowerCase();
    return st.list.filter((e) => {
      if (q && !`${e.hostname} ${(e.info.ips || []).join(' ')} ${osLabel(e.info)} ${e.info.model || ''} ${e.tags.join(' ')}`.toLowerCase().includes(q)) return false;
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
        case 'alerts-off': return !e.notify_offline;
      }
      return true;
    });
  };
  const sortKey = {
    status: (e) => (e.online ? 0 : Date.now() / 1000 - e.last_seen), hostname: (e) => e.hostname.toLowerCase(), os: (e) => osLabel(e.info).toLowerCase(),
    cpu: (e) => -e.metrics.cpu_percent || 0, mem: (e) => -e.metrics.mem_percent || 0, disk: (e) => -maxDisk(e.metrics),
    updates: (e) => -(e.security_count * 1000 + e.update_count),
  };

  const render = () => {
    const rows = filtered().sort((a, b) => { const x = sortKey[st.sort](a), y = sortKey[st.sort](b); return (x < y ? -1 : x > y ? 1 : 0) * st.dir; });
    $('#e-count').textContent = `${st.list.filter((e) => e.online).length} online, ${st.list.length} total`;
    $$('th[data-sort]', el).forEach((th) => {
      const on = th.dataset.sort === st.sort;
      if (!th.dataset.label) th.dataset.label = th.textContent;
      th.innerHTML = th.dataset.label + (on ? sortMark(-st.dir) : '');
      on ? th.setAttribute('aria-sort', st.dir > 0 ? 'ascending' : 'descending') : th.removeAttribute('aria-sort');
    });
    // Drop selections that no longer exist.
    const ids = new Set(st.list.map((e) => e.id));
    [...st.selected].forEach((id) => ids.has(id) || st.selected.delete(id));
    $('#selbar').hidden = st.selected.size === 0;
    $('#sel-n').textContent = `${st.selected.size} selected`;
    $('#sel-all').checked = rows.length > 0 && rows.every((e) => st.selected.has(e.id));
    if (!st.list.length) {
      $('#e-body').innerHTML = `<tr><td colspan="9"><div class="empty"><strong>No endpoints have enrolled yet</strong>Install the agent from <a href="#/settings">Settings</a>; machines appear here within seconds.</div></td></tr>`;
      return;
    }
    if (!rows.length) { $('#e-body').innerHTML = '<tr><td colspan="9"><div class="empty">No endpoints match these filters.</div></td></tr>'; return; }
    $('#e-body').innerHTML = rows.map((e) => {
      const m = e.metrics || {};
      const upd = e.update_count
        ? `<span class="num">${e.update_count}</span>${e.security_count ? `<span class="sec-count">${e.security_count} security</span>` : ''}`
        : !supports(e, 'scan') ? '<span class="faint">–</span>' : (e.scanned_at ? `<span class="pill good-text" style="gap:5px">${icon('check')}Up to date</span>` : '<span class="faint">Not scanned</span>');
      const under = `${e.reboot_required ? `<span class="badge warning">${icon('restart')}Reboot</span>` : ''}${e.agent_update_available ? '<span class="badge info" title="This server distributes a different agent build">Agent update</span>' : ''}${e.tags.map((t) => `<span class="tag">${esc(t)}</span>`).join('')}${offlineAlertsOff(e)}`;
      const on = st.selected.has(e.id);
      return `<tr class="clickable ${on ? 'sel' : ''}" data-href="#/endpoints/${esc(e.id)}">
        <td class="check"><input type="checkbox" data-sel="${esc(e.id)}" ${on ? 'checked' : ''} aria-label="Select ${esc(e.hostname)}"></td>
        <td><a class="name" href="#/endpoints/${esc(e.id)}">${esc(e.hostname)}</a>${under ? `<div class="under">${under}</div>` : ''}</td>
        <td>${onlinePill(e)}</td>
        <td class="hide-sm">${esc(osLabel(e.info))}<div class="faint small">${esc(isDevice(e) ? e.info.model || '' : `${e.info.pkg_manager || ''}, ${e.info.arch || ''}`)}</div></td>
        <td class="mono hide-md">${esc((e.info.ips || [])[0] || '–')}</td>
        <td class="hide-sm">${e.online && !lacks(e, 'cpu') ? meter(m.cpu_percent) : '<span class="faint">–</span>'}</td>
        <td class="hide-sm">${e.online && !lacks(e, 'mem') ? meter(m.mem_percent) : '<span class="faint">–</span>'}</td>
        <td class="hide-sm">${lacks(e, 'disks') ? '<span class="faint">–</span>' : meter(maxDisk(m))}</td>
        <td class="nowrap upd">${upd}${e.scan_error ? ` <span class="badge critical" title="${esc(e.scan_error)}">Scan error</span>` : ''}</td></tr>`;
    }).join('');
  };

  const load = async () => {
    st.list = await get('/api/endpoints');
    const tags = [...new Set(st.list.flatMap((e) => e.tags))].sort();
    const sel = $('#f-tag');
    const cur = sel.value;
    sel.innerHTML = '<option value="">All tags</option>' + tags.map((t) => `<option>${esc(t)}</option>`).join('');
    sel.value = tags.includes(cur) ? cur : '';
    const oses = [...new Set(['linux', 'windows', ...st.list.map((e) => e.info.os).filter(Boolean)])];
    if ($('#f-os').options.length !== oses.length + 1) { $('#f-os').innerHTML = optionsHTML([['', 'All OS'], ...oses.map((o) => [o, osName(o)])], st.os); }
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
    if (act === 'offline_alerts') offlineAlertsModal(eps, load);
    if (act === 'ask') { handoff.questionTargets = eps.map((x) => ({ id: x.id, hostname: x.hostname })); location.hash = '#/interact'; }
  });
  return poller(load, 5000);
}

// ---------------------------------------------------------------- endpoint detail
function viewEndpoint(el, id) {
  let range = 3600;
  const st = { ep: null, selected: new Set(), updFilter: '' };
  el.innerHTML = '<div class="band"><h1>&nbsp;</h1></div>';
  let mounted = false, closeMenu = () => {}, closeSoftware = () => {}, closeCVEs = () => {}, closeHardening = () => {}, interfaces = null;

  const mount = () => {
    el.innerHTML = `
      <div class="band">
      <div class="page-head"><h1 id="ep-name"></h1><span id="ep-status" class="ep-meta"></span><span class="spacer"></span>
        <div class="icon-group">
          <button class="btn btn-ghost btn-icon" data-act="scan" type="button" aria-label="Scan for updates" title="Scan for updates">${icon('refresh')}</button>
          <button class="btn btn-ghost btn-icon" data-act="tags" type="button" aria-label="Edit tags" title="Edit tags">${icon('tag')}</button>
          <div class="menu-wrap" id="ep-menu">
            <button class="btn btn-ghost btn-icon" type="button" aria-label="More actions" title="More actions" aria-haspopup="menu" aria-expanded="false">${icon('more')}</button>
            <div class="menu" role="menu" hidden>
              <button role="menuitem" data-act="patch" type="button">Deploy patches…</button>
              <button role="menuitem" data-act="update_agent" type="button" hidden>Update agent…</button>
              <button role="menuitem" data-act="reboot" type="button">Reboot…</button>
              <button role="menuitem" data-act="offline_alerts" type="button">Turn off offline alerts</button>
              <hr>
              <button role="menuitem" class="btn-danger" data-act="delete" type="button">Remove endpoint…</button>
            </div>
          </div>
        </div></div>
      <div id="ep-live"></div></div>
      <div class="body">
      <div class="grid main-side roomy">
        <div class="panel"><div class="card-head"><h2>Performance</h2><span class="faint small" id="ep-sampled"></span><span class="spacer"></span>${rangeSeg(range)}</div>
          <div class="grid g2 roomy" id="ep-charts">
            <div data-value="cpu"><div class="chart-title"><strong>CPU</strong></div><div id="c-cpu"></div></div>
            <div data-value="mem"><div class="chart-title"><strong>Memory</strong></div><div id="c-mem"></div></div>
            <div data-value="disks"><div class="chart-title"><strong>Fullest filesystem</strong></div><div id="c-disk"></div></div>
            <div data-value="net"><div class="chart-title"><strong>Network</strong><span class="legend"><span><i style="background:var(--series-1)"></i>Received</span><span><i style="background:var(--series-2)"></i>Sent</span></span></div><div id="c-net"></div></div>
          </div></div>
        <div class="panel"><h2>System</h2><dl class="kv" id="ep-info"></dl></div>
      </div>
      <div class="panel" id="ep-interfaces" hidden></div>
      <div class="panel" id="ep-fs"><h2>Filesystems</h2><div id="ep-disks"></div></div>
      <div class="panel" id="ep-procs"><div class="card-head"><h2>Processes</h2><span class="faint small" id="proc-meta"></span><span class="spacer"></span>
          <input type="search" placeholder="Filter processes…" id="proc-q" hidden>
          <button class="btn btn-sm btn-primary" id="proc-toggle" type="button">Start live view</button></div>
        <div id="proc-body"></div></div>
      <div class="panel" id="ep-updates"><div class="card-head"><h2 id="upd-title">Available updates</h2><span class="faint small" id="upd-scan"></span><span class="spacer"></span>
          <input type="search" placeholder="Filter updates…" id="upd-q">
          <button class="btn btn-sm btn-primary" data-act="install-selected" type="button" disabled>Install selected</button></div>
        <div id="upd-err"></div>
        <div class="table-wrap"><table><thead><tr><th class="check"><input type="checkbox" id="upd-all" aria-label="Select all updates"></th><th>Update</th><th class="hide-sm">Installed</th><th>Available</th><th>Severity</th><th class="hide-sm">Source</th></tr></thead><tbody id="upd-body"></tbody></table></div></div>
      <div class="panel"><h2>Recent jobs</h2><div class="table-wrap"><table><thead><tr><th>Action</th><th>Status</th><th>Started</th><th class="hide-sm">Duration</th><th></th></tr></thead><tbody id="ep-jobs"></tbody></table></div></div>
      <div class="panel" id="ep-hardening"></div>
      <div class="panel" id="ep-cves"></div>
      <div class="panel" id="ep-software"></div>
      </div>`;
    mounted = true;
    closeMenu = initMenu($('#ep-menu'));
    if (isDevice(st.ep)) {
      ['#ep-hardening', '#ep-cves', '#ep-software', '#ep-procs'].forEach((s) => $(s).remove());
      interfaces = mountInterfaces($('#ep-interfaces'), id);
    } else {
      closeHardening = mountEndpointHardening($('#ep-hardening'), id, () => st.ep.hostname);
      closeCVEs = mountEndpointCVEs($('#ep-cves'), id);
      closeSoftware = mountEndpointSoftware($('#ep-software'), id);
    }
    renderProcs();
    $('#proc-toggle')?.addEventListener('click', () => (live.on ? liveStop() : liveStart()));
    $('#proc-q')?.addEventListener('input', (e) => { live.q = e.target.value.toLowerCase(); renderProcs(); });
    $('#proc-body')?.addEventListener('click', (e) => {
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
      if (act === 'patch') patchModal({ target: ep.hostname, endpointIds: [id], count: 1, router: isDevice(ep) });
      if (act === 'tags') tagsModal([ep], load);
      if (act === 'offline_alerts') {
        const on = !ep.notify_offline;
        try {
          await api('PATCH', `/api/endpoints/${id}`, { notify_offline: on });
          toast(`Offline alerts turned ${on ? 'on' : 'off'} for ${ep.hostname}`, 'ok');
          load();
        } catch (err) { toast(err.message, 'error'); }
      }
      if (act === 'install-selected') {
        const pk = ep.updates.filter((u) => st.selected.has(u.id)).map((u) => ({ id: u.id, label: u.name }));
        patchModal({ target: ep.hostname, endpointIds: [id], packages: pk, count: 1, router: isDevice(ep) });
      }
      if (act === 'approve' || act === 'revoke') {
        const u = ep.updates.find((x) => x.id === e.target.closest('[data-id]').dataset.id);
        if (u && await setApproval(ep.info.pkg_manager, u.id, u.name, [u.new_version || ''], act === 'approve')) load();
      }
      if (act === 'delete') {
        const text = !isDevice(ep) ? '' : ep.info.os === 'unifi' ? `Remove <strong>${esc(ep.hostname)}</strong> and its history? It comes back for as long as the UniFi controller lists it. To stop monitoring the controller, remove it under Settings.`
          : `Stop monitoring <strong>${esc(ep.hostname)}</strong> and remove its history? Nothing is changed on the device.`;
        if (await confirmModal('Remove endpoint', text || `Remove <strong>${esc(ep.hostname)}</strong> and its history? If the agent is still installed it will re-enroll as a new endpoint; uninstall it first with <code>ranium-agent uninstall</code>.`, 'Remove', true)) {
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
    const policy = e.update_policy || {};
    const out = new Set(e.updates.filter((u) => blocked(policy[u.id])).map((u) => u.id)).size;
    if (out) $('#upd-title').textContent += `, ${out} held or excluded`;
    $('#upd-scan').textContent = e.scanned_at ? `scanned ${ago(e.scanned_at)}` : 'not scanned yet';
    $('#upd-err').innerHTML = e.scan_error ? `<div class="callout" style="margin-bottom:12px"><span><strong>Last scan failed:</strong> ${esc(e.scan_error)}</span></div>` : '';
    const btn = $('[data-act=install-selected]', el);
    btn.disabled = st.selected.size === 0;
    btn.hidden = !supports(e, 'patch');
    btn.textContent = st.selected.size ? `Install ${st.selected.size} selected` : 'Install selected';
    const rows = visibleUpdates();
    $('#upd-all').checked = rows.length > 0 && rows.every((u) => st.selected.has(u.id));
    if (!e.updates.length) {
      $('#upd-body').innerHTML = `<tr><td colspan="6"><div class="empty">${e.scanned_at ? '<strong class="good-text">Up to date</strong>No updates available as of the last scan.' : 'Waiting for the first scan…'}</div></td></tr>`;
      return;
    }
    const why = (u) => {
      const d = policy[u.id];
      if (!d) return '';
      const act = { held: 'approve', approved: 'revoke' }[d.kind];
      return `<div class="small" style="margin-top:4px">${decisionBadge(d)} <span class="faint">${esc(decisionText(d))}</span>${act ? ` <button class="btn btn-sm btn-row" data-act="${act}" data-id="${esc(u.id)}" type="button">${act === 'approve' ? 'Approve' : 'Withdraw approval'}</button>` : ''}</div>`;
    };
    $('#upd-body').innerHTML = rows.map((u) => `<tr class="${st.selected.has(u.id) ? 'sel' : ''}">
      <td class="check"><input type="checkbox" data-upd="${esc(u.id)}" ${st.selected.has(u.id) ? 'checked' : ''} aria-label="Select ${esc(u.name)}"></td>
      <td><strong>${esc(u.name)}</strong>${u.title && u.title !== u.name ? `<div class="faint small">${esc(u.title)}</div>` : ''}${why(u)}</td>
      <td class="mono faint hide-sm">${esc(u.current_version || '–')}</td><td class="mono">${esc(u.new_version || (u.size_bytes ? fmtBytes(u.size_bytes) : '–'))}</td>
      <td class="nowrap">${sevBadge(u.severity, u.security)}</td><td class="faint small hide-sm">${esc(u.repo || '')}</td></tr>`).join('');
  };

  const load = async () => {
    let e;
    try { e = await get(`/api/endpoints/${id}`); } catch (err) {
      el.innerHTML = `<div class="body empty"><strong>${esc(err.message)}</strong><a href="#/endpoints">Back to endpoints</a></div>`;
      throw err;
    }
    e.updates = e.updates || []; // omitted from the JSON when empty
    st.ep = e;
    if (!mounted) { mount(); loadCharts(); }
    const i = e.info, m = e.metrics || {};
    $('#ep-name').textContent = e.hostname;
    $('#ep-status').innerHTML = `${onlinePill(e)} ${e.reboot_required ? `<span class="badge warning">${icon('restart')}Reboot pending</span>` : ''} ${e.tags.map((t) => `<span class="tag">${esc(t)}</span>`).join('')} ${offlineAlertsOff(e)}`;
    $('[data-act=offline_alerts]', el).textContent = `Turn ${e.notify_offline ? 'off' : 'on'} offline alerts`;
    $$('[data-value]', el).forEach((x) => { x.hidden = lacks(e, x.dataset.value); });
    $$('#ep-menu [data-act=patch]').forEach((b) => { b.hidden = !supports(e, 'patch'); });
    $$('#ep-menu [data-act=reboot]').forEach((b) => { b.hidden = !supports(e, 'reboot'); });
    $('.icon-group [data-act=scan]', el).hidden = !supports(e, 'scan');
    $('#ep-updates').hidden = !supports(e, 'scan');
    $('#ep-fs').hidden = lacks(e, 'disks');
    interfaces?.update(m.interfaces || []);
    $('#ep-info').innerHTML = (isDevice(e) ? [
      ['System', osLabel(i)], ['Model', i.model], ['Serial number', i.serial], ['Description', i.platform_family === 'mikrotik' ? '' : i.platform_family],
      ['CPU', i.cpu_model ? `${i.cpu_model}${i.cpu_cores > 1 ? ` (${i.cpu_cores} cores)` : ''}` : ''], ['Memory', i.mem_total ? fmtBytes(i.mem_total) : ''],
      ['IP addresses', (i.ips || []).join(', ')], ['Uptime', fmtDuration(m.uptime)],
      ['Radios', (m.radios || []).map((r) => `${r.band}${r.retries ? ` (${r.retries}% retries)` : ''}`).join(', ')],
      ['Monitored from', e.relay || 'an agent that was removed'], ['Added', fmtTime(e.first_seen)], ['Last seen', ago(e.last_seen)], ['Endpoint ID', e.id],
    ].filter(([, v]) => v) : [
      ['OS', osLabel(i)], ['Kernel', i.kernel_version], ['Architecture', i.arch], ['Package manager', i.pkg_manager],
      ['CPU', `${i.cpu_model || '–'}${i.cpu_cores ? ` (${i.cpu_cores} threads)` : ''}`], ['Memory', fmtBytes(i.mem_total)],
      ['IP addresses', (i.ips || []).join(', ') || '–'], ['Uptime', fmtDuration(m.uptime)], ['Agent', `${i.agent_version || '–'}${e.agent_update_available ? ' (update available)' : ''}`],
      ['Enrolled', fmtTime(e.first_seen)], ['Last seen', `${ago(e.last_seen)}`], ['Endpoint ID', e.id],
    ]).map(([k, v]) => `<dt>${k}</dt><dd>${esc(v || '–')}</dd>`).join('');
    $('[data-act=update_agent]', el).hidden = !e.agent_update_available;
    if (!isDevice(e)) $('#proc-toggle').disabled = !e.online && !live.on;
    $('#ep-sampled').textContent = m.ts ? `sampled ${ago(m.ts)}` : '';
    const tiles = [['CPU', fmtPct(m.cpu_percent), 'cpu'], ['Memory', fmtPct(m.mem_percent), 'mem'], ['Swap', fmtPct(m.swap_percent), 'swap'],
      ...(i.os !== 'windows' ? [['Load (1m)', (m.load1 ?? 0).toFixed(2), 'load']] : []), ['Processes', m.procs ?? '–', 'procs'],
      ...(m.clients != null ? [['Clients', m.clients]] : []),
      ['Net in', fmtRate(m.net_rx_bps), 'net'], ['Net out', fmtRate(m.net_tx_bps), 'net']].filter(([, , key]) => !lacks(e, key));
    const pct = { CPU: m.cpu_percent, Memory: m.mem_percent, Swap: m.swap_percent };
    $('#ep-live').innerHTML = `<div class="strip n${tiles.length}">${tiles.map(([label, value]) => kpiHTML({ label, value, cls: 'compact', tone: { crit: 'critical', warn: 'warning' }[level(pct[label])] || '' })).join('')}</div>`;
    $('#ep-disks').innerHTML = (m.disks || []).length ? `<div class="table-wrap"><table><thead><tr><th>Mount</th><th class="hide-sm">Type</th><th class="right hide-sm">Used</th><th class="right">Size</th><th style="width:40%">Usage</th></tr></thead><tbody>
      ${m.disks.map((d) => `<tr><td class="mono">${esc(d.mount)}</td><td class="faint hide-sm">${esc(d.fstype)}</td><td class="num right nowrap hide-sm">${fmtBytes(d.used)}</td><td class="num right nowrap">${fmtBytes(d.total)}</td><td>${meter(d.percent)}</td></tr>`).join('')}</tbody></table></div>` : '<div class="faint">No data</div>';
    renderUpdates();
    loadJobs();
  };
  const loadJobs = async () => {
    const jobs = await get(`/api/endpoints/${id}/jobs`);
    $('#ep-jobs').innerHTML = jobs.length ? jobs.slice(0, 15).map((j) => `<tr>
      <td><a class="name" href="#/actions/${j.action_id}">${esc(j.action_name)}</a> <span class="faint">#${j.action_id}</span></td><td>${statusPill(j.status)}</td>
      <td class="faint nowrap">${j.started_at ? ago(j.started_at) : '–'}</td>
      <td class="faint num hide-sm">${j.finished_at && j.started_at ? fmtDuration(Math.max(60, j.finished_at - j.started_at)).replace(/^1m$/, '< 1m') : (j.status === 'running' ? 'running…' : '–')}</td>
      <td class="right"><button class="btn btn-sm btn-row" data-job="${j.id}" type="button">Output</button></td></tr>`).join('')
      : '<tr><td colspan="5"><div class="empty">No jobs have run on this endpoint yet.</div></td></tr>';
  };
  const loadCharts = async () => {
    if (!mounted) return;
    interfaces?.refresh(range).catch(() => {});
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

  const PCOLS = [['pid', 'PID', 'right'], ['name', 'Name', ''], ['user', 'User', ''], ['cpu', 'CPU', ''], ['rss', 'Memory', ''], ['io_r', 'Disk read', 'right'], ['io_w', 'Disk write', 'right'], ['threads', 'Threads', 'right'], ['status', 'State', '']];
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
      ? (fresh ? '<span class="pill"><span class="dot good"></span>Live, updates every 2s</span>' : 'Waiting for the agent…')
      : (live.pausedHidden ? 'Paused while the tab is hidden' : (snap ? `Stopped, last snapshot ${ago(snap.time)}` : ''));
    if (!snap) {
      body.innerHTML = live.on
        ? '<div class="empty">Starting… the agent sends its first snapshot within a few seconds.</div>'
        : '<div class="empty"><strong>Live process list</strong>See what is using CPU and memory right now, like <code>top</code>. The agent only streams while this view is on.</div>';
      return;
    }
    const q = live.q;
    const rows = snap.procs.filter((p) => !q || `${p.pid} ${p.name} ${p.user} ${p.cmd}`.toLowerCase().includes(q));
    const k = live.sort;
    rows.sort((a, b) => { const x = a[k] ?? '', y = b[k] ?? ''; return (typeof x === 'string' ? x.localeCompare(y) : x - y) * live.dir; });
    const shown = snap.total > snap.procs.length ? ` (busiest ${snap.procs.length} shown)` : '';
    body.innerHTML = `<div class="stat-row proc-stats">${statHTML('CPU', fmtPct(snap.cpu_percent))}${statHTML('Memory', `${fmtPct(snap.mem_percent)} <small>${fmtBytes(snap.mem_used)} of ${fmtBytes(snap.mem_total)}</small>`)}${st.ep && st.ep.info.os !== 'windows' ? statHTML('Load (1m)', (snap.load1 ?? 0).toFixed(2)) : ''}${statHTML('Disk read / write', `${fmtRate(snap.io_r || 0)} <small>/</small> ${fmtRate(snap.io_w || 0)}`)}${statHTML('Processes', `${snap.total}${shown ? `<small>${shown}</small>` : ''}`)}</div>
      <div class="table-wrap proc-wrap"><table class="proc-table"><thead><tr>${PCOLS.map(([c, l, cls]) => `<th class="sortable ${cls}" data-psort="${c}"${live.sort === c ? ` aria-sort="${live.dir < 0 ? 'descending' : 'ascending'}"` : ''}>${l}${live.sort === c ? sortMark(live.dir) : ''}</th>`).join('')}</tr></thead><tbody>
      ${rows.length ? rows.map((p) => `<tr title="${esc(p.cmd || p.name)}">
        <td class="num mono right">${p.pid}</td>
        <td class="proc-name"><strong>${esc(p.name || '?')}</strong>${p.cmd && p.cmd !== p.name ? `<span class="faint mono proc-cmd">${esc(p.cmd)}</span>` : ''}</td>
        <td class="faint">${esc(p.user || '')}</td>
        <td class="ucell">${ubar(p.cpu, `${p.cpu.toFixed(1)}%`, p.cpu >= 80)}</td>
        <td class="ucell">${ubar(p.mem, `${fmtBytes(p.rss)} <span class="faint">${p.mem.toFixed(1)}%</span>`, p.mem >= 25)}</td>
        <td class="num right">${ioRate(p.io_r)}</td>
        <td class="num right">${ioRate(p.io_w)}</td>
        <td class="num right faint">${p.threads || ''}</td>
        <td class="faint">${esc(p.status || '')}</td></tr>`).join('') : `<tr><td colspan="${PCOLS.length}"><div class="empty">No processes match.</div></td></tr>`}
      </tbody></table></div>
      <p class="faint small" style="margin:10px 0 0">CPU is per core, like <code>top</code>: a process using two full cores shows 200%. Shows the top CPU users plus the biggest memory and disk users.</p>`;
  }

  const s1 = poller(load, 5000);
  const s2 = poller(loadCharts, 30000);
  return () => { s1(); s2(); liveStop(); closeMenu(); closeHardening(); closeCVEs(); closeSoftware(); document.removeEventListener('visibilitychange', onVisibility); };
}

// ---------------------------------------------------------------- interact
function viewInteract(el, actionId) {
  const targets = handoff.questionTargets;
  handoff.questionTargets = null;
  let sensors = [];
  el.innerHTML = `<div class="band"><div class="page-head"><h1>Ask the fleet</h1></div>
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
      <button class="btn btn-primary" type="submit">Ask</button>
      <span class="faint" id="q-desc"></span>
    </form></div>
    <div class="body">
    <div id="q-results"></div>
    <section><h2>Recent questions</h2><div class="table-wrap"><table><thead><tr><th>Question</th><th>Target</th><th>Asked</th><th>Responses</th></tr></thead><tbody id="q-recent"></tbody></table></div></section></div>`;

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
      box.innerHTML = `<div class="panel">
        <div class="card-head"><h2>${esc(r.action.name)}</h2><span class="faint">${esc(r.action.target)}</span><span class="spacer"></span>
          <span class="muted num">${r.answered} of ${r.total} answered${r.pending ? ` ${icon('busy', 'spin')}` : ''}</span></div>
        ${r.pending ? `<div class="progress" style="margin-bottom:14px"><i class="p-running" style="width:${pct}%"></i></div>` : ''}
        ${r.rows.length ? `<div class="table-wrap"><table><thead><tr><th>Answer</th><th class="right" style="width:90px">Count</th><th style="width:35%"></th></tr></thead><tbody>
          ${r.rows.map((row) => `<tr class="clickable" data-val="${esc(row.value)}"><td class="mono">${icon('caret', `caret${expanded.has(row.value) ? ' open' : ''}`)}${esc(row.value)}</td>
            <td class="right num">${row.count}</td><td><div class="answer-bar" style="width:${(row.count / maxC) * 100}%"></div></td></tr>
            ${expanded.has(row.value) ? `<tr class="expand-row"><td colspan="3"><div class="chips">${row.endpoints.map((ep) => `<a class="chip" href="#/endpoints/${esc(ep.id)}">${esc(ep.hostname)}</a>`).join('')}</div></td></tr>` : ''}`).join('')}
          </tbody></table></div>` : `<div class="empty">${r.pending ? 'Waiting for answers…' : 'No answers.'}</div>`}
        ${r.errors.length ? `<h3 style="margin-top:${r.rows.length ? 32 : 16}px">Errors (${r.errors.length})</h3><div class="table-wrap"><table><tbody>${r.errors.map((x) => `<tr><td><a href="#/endpoints/${esc(x.id)}">${esc(x.hostname)}</a></td><td class="mono">${esc(x.error)}</td></tr>`).join('')}</tbody></table></div>` : ''}
        ${r.pending ? `<div class="faint small" style="margin-top:${r.rows.length || r.errors.length ? 28 : 0}px">Offline endpoints answer when they reconnect (until ${esc(fmtTime(r.action.expires_at))}).</div>` : ''}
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
      <td><a class="name" href="#/interact/${a.id}">${esc(a.name)}</a></td><td class="faint">${esc(a.target)}</td><td class="faint nowrap">${ago(a.created_at)}</td>
      <td class="num">${(a.counts.succeeded || 0) + (a.counts.failed || 0)} / ${a.total}</td></tr>`).join('')
      : '<tr><td colspan="4"><div class="empty">No questions asked yet.</div></td></tr>';
  }, 10000);
  return () => { stopRes && stopRes(); stopRecent(); };
}

// ---------------------------------------------------------------- patches
function viewPatches(el) {
  const st = { groups: [], selected: new Set(), q: '', sec: false, pm: '', rules: '', expanded: new Set() };
  let rules = [], oldAgents = [];
  el.innerHTML = `<div class="band"><div class="page-head"><h1>Patching</h1><span class="spacer"></span>
      <button class="btn" data-act="scan-all" type="button">Scan all endpoints</button>
      <button class="btn btn-primary" data-act="deploy-all" type="button">Deploy to fleet…</button></div>
    <div id="p-kpis"></div></div>
    <div class="body">
    <div class="toolbar">
      <input class="search" type="search" placeholder="Search packages, KBs…" id="p-q">
      <select id="p-pm"><option value="">All package managers</option><option>apt</option><option>dnf</option><option>apk</option><option>windows</option><option>routeros</option></select>
      <select id="p-rules" aria-label="Patch rules"><option value="">Any rule state</option><option value="held">Held</option><option value="excluded">Excluded</option><option value="approved">Approved</option><option value="free">Not blocked anywhere</option></select>
      <label class="inline"><input type="checkbox" id="p-sec"> Security only</label>
    </div>
    <div class="selbar" id="p-selbar" hidden><strong id="p-seln"></strong>
      <button class="btn btn-sm btn-primary" data-act="deploy-sel" type="button">Deploy selected…</button>
      <button class="btn btn-sm btn-ghost" data-act="clear" type="button" aria-label="Clear selection" title="Clear selection">${icon('close')}</button></div>
    <div class="table-wrap"><table><thead><tr><th class="check"><input type="checkbox" id="p-all" aria-label="Select all"></th><th>Update</th><th class="hide-sm">Platform</th><th>Severity</th><th class="hide-sm">Available version</th><th class="right">Endpoints</th><th class="hide-sm"></th></tr></thead><tbody id="p-body"></tbody></table></div>
    <section><div class="card-head"><h2>Patch rules</h2><span class="spacer"></span><button class="btn btn-sm" data-act="new-rule" type="button">New rule…</button></div>
      <div id="r-old"></div>
      <div class="table-wrap"><table><thead><tr><th>Rule</th><th class="hide-sm">Applies to</th><th class="hide-sm">Note</th><th class="hide-sm">Created</th><th></th></tr></thead><tbody id="r-body"></tbody></table></div></section>
    <section><div class="card-head"><h2>Recent deployments</h2><span class="spacer"></span><a href="#/actions">All actions</a></div>
      <div class="table-wrap"><table><thead><tr><th>Deployment</th><th class="hide-sm">Target</th><th>Started</th><th style="width:34%">Progress</th></tr></thead><tbody id="p-deps"></tbody></table></div></section></div>`;

  const byRule = (g, kind) => g.endpoints.filter((e) => e.policy?.kind === kind);
  const visible = () => st.groups.filter((g) => (!st.sec || g.security) && (!st.rules || (st.rules === 'free' ? !g.endpoints.some((e) => blocked(e.policy)) : byRule(g, st.rules).length)) && (!st.pm || g.pkg_manager === st.pm)
    && (!st.q || `${g.name} ${g.title || ''} ${g.kb || ''}`.toLowerCase().includes(st.q)));

  const render = () => {
    const keys = new Set(st.groups.map((g) => g.key));
    [...st.selected].forEach((k) => keys.has(k) || st.selected.delete(k));
    const sec = st.groups.filter((g) => g.security);
    const eps = new Set(st.groups.flatMap((g) => g.endpoints.map((e) => e.id)));
    const crit = st.groups.filter((g) => g.severity === 'critical').length;
    $('#p-kpis').innerHTML = `<div class="strip n4">${[
      { label: 'Missing updates', value: st.groups.length, foot: 'distinct packages and KBs' },
      { label: 'Security updates', value: sec.length, foot: `${crit} rated critical`, tone: sec.length ? 'critical' : '' },
      { label: 'Endpoints affected', value: eps.size, foot: 'from their latest scan' },
      { label: 'Installs pending', value: st.groups.reduce((n, g) => n + g.endpoints.length, 0), foot: 'across all endpoints' },
    ].map(kpiHTML).join('')}</div>`;
    const rows = visible();
    $('#p-selbar').hidden = !st.selected.size;
    $('#p-seln').textContent = `${st.selected.size} update${st.selected.size === 1 ? '' : 's'} selected`;
    $('#p-all').checked = rows.length > 0 && rows.every((g) => st.selected.has(g.key));
    if (!st.groups.length) { $('#p-body').innerHTML = '<tr><td colspan="7"><div class="empty"><strong class="good-text">Fleet is up to date</strong>No missing updates reported by any endpoint.</div></td></tr>'; return; }
    if (!rows.length) { $('#p-body').innerHTML = '<tr><td colspan="7"><div class="empty">No updates match these filters.</div></td></tr>'; return; }
    $('#p-body').innerHTML = rows.slice(0, 500).map((g) => {
      const vers = [...new Set(g.endpoints.map((e) => e.new_version).filter(Boolean))];
      const open = st.expanded.has(g.key);
      // How many of the endpoints it is blocked on, unless that's all of them.
      const badges = ['excluded', 'held', 'approved'].map((k) => { const l = byRule(g, k); return decisionBadge(l[0]?.policy, l.length && l.length < g.endpoints.length ? ` on ${l.length} of ${g.endpoints.length}` : ''); }).join(' ');
      const held = byRule(g, 'held'), approved = byRule(g, 'approved');
      return `<tr class="${st.selected.has(g.key) ? 'sel' : ''}">
        <td class="check"><input type="checkbox" data-sel="${esc(g.key)}" ${st.selected.has(g.key) ? 'checked' : ''} aria-label="Select ${esc(g.name)}"></td>
        <td><strong>${esc(g.name)}</strong>${g.title && g.title !== g.name ? `<div class="faint small">${esc(g.title)}</div>` : ''}${badges.trim() ? `<div class="small" style="margin-top:4px">${badges}</div>` : ''}</td>
        <td class="muted hide-sm">${esc(g.pkg_manager)}</td>
        <td class="nowrap">${sevBadge(g.severity, g.security)}</td>
        <td class="mono hide-sm">${esc(vers.slice(0, 2).join(', ') || '–')}${vers.length > 2 ? ` +${vers.length - 2}` : ''}</td>
        <td class="right"><button class="btn btn-sm btn-ghost num" data-exp="${esc(g.key)}" type="button" aria-expanded="${open}" aria-label="${g.endpoints.length} endpoints" style="margin:-4px -10px -4px 0">${icon('caret', `caret${open ? ' open' : ''}`)}${g.endpoints.length}</button></td>
        <td class="right nowrap hide-sm">${held.length ? `<button class="btn btn-sm btn-row" data-approve="${esc(g.key)}" type="button">Approve</button>` : approved.length ? `<button class="btn btn-sm btn-row" data-revoke="${esc(g.key)}" type="button">Withdraw approval</button>` : ''}<button class="btn btn-sm btn-row" data-deploy="${esc(g.key)}" type="button">Deploy</button></td></tr>
        ${open ? `<tr class="expand-row"><td></td><td colspan="6"><div class="chips">${g.endpoints.map((e) => `<a class="chip" href="#/endpoints/${esc(e.id)}" title="${esc(e.current_version || '')} → ${esc(e.new_version || '')}">${esc(e.hostname)}</a>`).join('')}</div>${[...new Set(g.endpoints.filter((e) => e.policy).map((e) => `${decisionText(e.policy)}: ${byRule(g, e.policy.kind).filter((x) => decisionText(x.policy) === decisionText(e.policy)).map((x) => x.hostname).join(', ')}`))].map((t) => `<div class="faint small" style="margin-top:8px">${esc(t)}</div>`).join('')}</td></tr>` : ''}`;
    }).join('') + (rows.length > 500 ? `<tr><td colspan="7" class="faint">Showing 500 of ${rows.length}; refine the filter to see more.</td></tr>` : '');
  };

  const drawRules = () => {
    $('#r-old').innerHTML = oldAgents.length ? `<div class="callout" style="margin-bottom:12px"><span><strong>${plural(oldAgents.length, 'endpoint')}</strong> covered by these rules run${oldAgents.length === 1 ? 's' : ''} an agent too old to enforce them, so nothing is installed there: ${oldAgents.slice(0, 10).map((e) => `<a href="#/endpoints/${esc(e.id)}">${esc(e.hostname)}</a>`).join(', ')}${oldAgents.length > 10 ? ` and ${oldAgents.length - 10} more` : ''}. <a href="#/settings">Update the agents</a>.</span></div>` : '';
    $('#r-body').innerHTML = rules.length ? rules.map((x) => `<tr>
      <td><strong>${x.kind === 'exclude' ? 'Never install' : `Wait ${plural(x.days, 'day')} before installing`} <span class="mono">${esc(x.pattern)}</span></strong>${x.kind === 'hold' ? `<div class="faint small">Security updates ${x.security_exempt ? 'install without waiting' : 'wait too'}</div>` : ''}</td>
      <td class="muted hide-sm">${x.tag ? `Tagged ${esc(x.tag)}` : x.os ? `${esc(osName(x.os))} endpoints` : 'All endpoints'}</td>
      <td class="muted hide-sm">${esc(x.note || '')}</td><td class="faint nowrap hide-sm">${ago(x.created_at)}<div class="small">by ${esc(x.created_by)}</div></td>
      <td class="right nowrap"><button class="btn btn-sm btn-row" data-rule-edit="${x.id}" type="button">Edit</button><button class="btn btn-sm btn-ghost btn-danger" data-rule-del="${x.id}" type="button">Delete</button></td></tr>`).join('')
      : '<tr><td colspan="5"><div class="empty"><strong>No patch rules</strong>Deployments and schedules install every update they ask for. Add a rule to exclude packages, or to wait some days before installing new updates.</div></td></tr>';
  };
  const loadGroups = async () => { const g = await get('/api/patches'); if (el.isConnected) { st.groups = g; render(); } };
  const loadRules = async () => { const r = await get('/api/patch-rules'); if (el.isConnected) { ({ rules, old_agents: oldAgents } = r); drawRules(); } };
  const refresh = () => Promise.all([loadGroups(), loadRules()]).catch((e) => toast(e.message, 'error'));
  const editRule = async (rule) => {
    try { ruleModal({ rule, endpoints: await get('/api/endpoints'), onDone: refresh }); } catch (e) { toast(e.message, 'error'); }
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
  $('#p-rules').addEventListener('change', (e) => { st.rules = e.target.value; render(); });
  $('#p-sec').addEventListener('change', (e) => { st.sec = e.target.checked; render(); });
  $('#p-all').addEventListener('change', (e) => { visible().forEach((g) => (e.target.checked ? st.selected.add(g.key) : st.selected.delete(g.key))); render(); });
  $('#p-body').addEventListener('change', (e) => { const k = e.target.dataset.sel; if (k) { e.target.checked ? st.selected.add(k) : st.selected.delete(k); render(); } });
  el.addEventListener('click', async (e) => {
    const exp = e.target.closest('[data-exp]')?.dataset.exp;
    if (exp) { st.expanded.has(exp) ? st.expanded.delete(exp) : st.expanded.add(exp); render(); return; }
    const dep = e.target.closest('[data-deploy]')?.dataset.deploy;
    if (dep) { deployGroups(st.groups.filter((g) => g.key === dep)); return; }
    const appr = e.target.closest('[data-approve],[data-revoke]')?.dataset;
    if (appr) {
      const approve = !!appr.approve, g = st.groups.find((x) => x.key === (appr.approve || appr.revoke));
      const versions = [...new Set(byRule(g, approve ? 'held' : 'approved').map((x) => x.new_version || ''))];
      if (await setApproval(g.pkg_manager, g.id, g.name, versions, approve)) refresh();
      return;
    }
    const edit = e.target.closest('[data-rule-edit]')?.dataset.ruleEdit;
    if (edit) { editRule(rules.find((x) => x.id === +edit)); return; }
    const del = e.target.closest('[data-rule-del]')?.dataset.ruleDel;
    if (del) {
      const x = rules.find((y) => y.id === +del);
      if (!(await confirmModal('Delete patch rule', `Delete “${esc(x.label)}”? Updates it blocks can be installed by the next deployment or schedule, and by deployments still waiting to start.`, 'Delete', true))) return;
      try { await api('DELETE', `/api/patch-rules/${x.id}`); toast('Rule deleted', 'ok'); } catch (err) { toast(err.message, 'error'); }
      refresh();
      return;
    }
    const act = e.target.closest('[data-act]')?.dataset.act;
    if (act === 'new-rule') editRule();
    if (act === 'clear') { st.selected.clear(); render(); }
    if (act === 'deploy-sel') deployGroups(st.groups.filter((g) => st.selected.has(g.key)));
    if (act === 'deploy-all') patchModal({ target: 'All endpoints', filter: {} });
    if (act === 'scan-all') createAction({ kind: 'scan', filter: {} });
  });

  const s1 = poller(() => Promise.all([loadGroups(), loadRules()]), 15000);
  const s2 = poller(async () => {
    const deps = await get('/api/actions?kind=patch&limit=8');
    $('#p-deps').innerHTML = deps.length ? deps.map((a) => `<tr class="clickable" data-href="#/actions/${a.id}"><td><a class="name" href="#/actions/${a.id}">${esc(a.name)}</a></td>
      <td class="muted hide-sm">${esc(a.target)}</td><td class="faint nowrap">${a.not_before > Date.now() / 1000 ? `scheduled ${esc(fmtTime(a.not_before))}` : ago(a.created_at)}</td>
      <td>${progressBar(a.counts, a.total)}<div class="faint small">${esc(progressText(a))}</div></td></tr>`).join('')
      : '<tr><td colspan="4"><div class="empty">No deployments yet.</div></td></tr>';
  }, 5000);
  return () => { s1(); s2(); };
}

// ---------------------------------------------------------------- actions
function viewActions(el) {
  el.innerHTML = `<div class="band"><div class="page-head"><h1>Actions</h1><span class="sub">Patch deployments, scans and reboots</span></div></div><div class="body">
    <div class="table-wrap"><table><thead><tr><th class="hide-sm">#</th><th>Action</th><th class="hide-sm">Type</th><th class="hide-sm">Target</th><th>Created</th><th style="width:30%">Progress</th></tr></thead><tbody id="a-body"></tbody></table></div></div>`;
  return poller(async () => {
    const list = await get('/api/actions?limit=200');
    $('#a-body').innerHTML = list.length ? list.map((a) => `<tr class="clickable" data-href="#/actions/${a.id}">
      <td class="faint num hide-sm">${a.id}</td><td><a class="name" href="#/actions/${a.id}">${esc(a.name)}</a></td>
      <td class="muted hide-sm">${esc(KIND_LABEL[a.kind] || a.kind)}</td><td class="muted hide-sm">${esc(a.target)}</td>
      <td class="faint nowrap">${ago(a.created_at)}<div class="small">by ${esc(a.created_by)}</div></td>
      <td>${progressBar(a.counts, a.total)}<div class="faint small">${esc(progressText(a))}</div></td></tr>`).join('')
      : '<tr><td colspan="6"><div class="empty"><strong>No actions yet</strong>Deploy patches from the Patching page or an endpoint.</div></td></tr>';
  }, 5000);
}

// A patch rollout's job whose install is done but whose health isn't verified yet.
const isChecking = (j) => j.status === 'succeeded' && !!j.health && !j.settled_at;
// The server settles health.reboot within seconds; until then go by the agent's report.
const awaitsReboot = (j) => !j.health.back_at && !!(j.health.reboot ?? j.result?.reboot);
function checkText(j) {
  const h = j.health;
  if (!h.back_at) return awaitsReboot(j) ? 'Waiting for it to come back from the reboot' : 'Waiting for it to check in again';
  return h.detail ? `Waiting: ${h.detail}` : 'Checking its services';
}

// Where a patch rollout is and what it is waiting for.
function patchWaveHTML(a, jobs) {
  const ro = a.params.rollout, c = a.counts, n = (l) => plural(l.length, 'endpoint');
  const line = (t) => `<div class="muted" style="margin-top:10px">${t}</div>`;
  const pending = jobs.filter((j) => j.status === 'pending'), checking = jobs.filter(isChecking);
  const installing = (c.queued || 0) + (c.running || 0);
  const wave = Math.max(0, ...jobs.map((j) => j.wave || 0));
  const current = jobs.filter((j) => j.wave === wave);
  if (!pending.length && !installing && !checking.length) return a.note ? '' : line('Rollout complete.');
  if (!wave && a.not_before > Date.now() / 1000) return line('The rollout has not started yet.');
  const canaryStage = wave && current.every((j) => j.health?.canary);
  const later = Math.ceil(pending.length / ro.batch_size);
  const at = !wave ? 'Not started' : `Wave ${wave}${canaryStage ? ' (canary)' : ''}${later ? ` of about ${wave + later}` : a.note ? '' : ` of ${wave}`}`;
  const rest = pending.length ? `, ${n(pending)} waiting for a later wave` : '';
  let why;
  if (installing || checking.length) {
    const reboot = checking.filter(awaitsReboot), back = checking.filter((j) => !j.health.back_at && !awaitsReboot(j)), services = checking.filter((j) => j.health.back_at);
    const bits = [installing && `${plural(installing, 'endpoint')} to finish installing`, reboot.length && `${n(reboot)} to come back from the reboot`,
      back.length && `${n(back)} to check in again`, services.length && `services on ${n(services)}`].filter(Boolean);
    why = `Waiting for ${bits.join(', ')}.${pending.length ? ` The next wave starts when this one is healthy${ro.soak_minutes ? `, after a wait of ${soakText(ro.soak_minutes)}` : ''}.` : ''}`;
  } else {
    const done = jobs.filter((j) => j.status === 'succeeded' || j.status === 'failed').map((j) => Math.max(j.finished_at, j.settled_at || 0));
    const next = done.length ? Math.max(...done) + (ro.soak_minutes || 0) * 60 : 0;
    const needCanary = ro.canaries && !jobs.some((j) => (j.health?.canary ? j.status === 'succeeded' : j.wave));
    why = next > Date.now() / 1000 ? `This wave is done. The next one starts at ${fmtTime(next)}.`
      : needCanary ? 'Waiting for a canary endpoint to come online or finish other work.'
        : 'Waiting for the remaining endpoints to come online or finish other work.';
    if (next >= a.expires_at) why = `This wave is done. The time for starting installs ends at ${fmtTime(a.expires_at)}, before the next wave is due.`;
  }
  return line(`${esc(at + rest)}. ${esc(why)}`);
}

function viewAction(el, id) {
  el.innerHTML = '<div class="band"><h1>&nbsp;</h1></div>';
  let mounted = false, filter = '';
  return poller(async () => {
    const { action: a, jobs } = await get(`/api/actions/${id}`);
    if (!mounted) {
      el.innerHTML = `<div class="band"><div class="crumb"><a href="#/actions">Actions</a> / #${a.id}</div>
        <div class="page-head"><h1>${esc(a.name)}</h1><span class="tag">${esc(KIND_LABEL[a.kind] || a.kind)}</span><span class="spacer"></span>
          <button class="btn btn-danger" id="a-cancel" type="button">Cancel remaining jobs</button></div>
        <div id="a-prog"></div></div>
        <div class="body"><dl class="kv facts-kv" id="a-kv"></dl>
        <div class="toolbar"><div class="seg" id="a-filter">${['', 'failed', 'running', 'queued', ...(a.params?.rollout ? ['pending'] : []), 'succeeded'].map((s) => `<button type="button" data-f="${s}" class="${s === filter ? 'on' : ''}">${s ? esc(STATUS_LABEL[s] || titleCase(s)) : 'All'}<b></b></button>`).join('')}</div></div>
        <div class="table-wrap"><table><thead><tr><th>Endpoint</th><th>Status</th><th class="hide-sm">Started</th><th class="hide-sm">Finished</th><th></th></tr></thead><tbody id="a-jobs"></tbody></table></div><section id="a-left" hidden></section></div>`;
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
    if (ro?.canary_tag) details.push(['Canary', `${ro.canary_tag} (${ro.canaries ? plural(ro.canaries, 'endpoint') : 'none needed these updates'})`]);
    if (ro?.soak_minutes) details.push(['Wait between waves', soakText(ro.soak_minutes)]);
    if (ro?.services) details.push(['Services checked', ro.services.join(', ')]);
    $('#a-kv').innerHTML = details.map(([k, v]) => `<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join('');
    const c = a.counts;
    let wave = '';
    if (ro && a.kind === 'patch') wave = patchWaveHTML(a, jobs);
    else if (ro) {
      const waves = Math.ceil(a.total / ro.batch_size);
      const released = a.total - (c.pending || 0) - (a.note ? (c.cancelled || 0) : 0);
      const active = (c.queued || 0) + (c.running || 0);
      wave = a.note ? '' : (c.pending || active)
        ? `<div class="muted" style="margin-top:10px">Wave ${Math.max(1, Math.ceil(released / ro.batch_size))} of ${waves}${c.pending ? `, ${c.pending} endpoint${c.pending === 1 ? '' : 's'} waiting for a later wave` : ''}. The next wave starts when this one is back on the new build.</div>`
        : '<div class="muted" style="margin-top:10px">Rollout complete.</div>';
    }
    $('#a-prog').innerHTML = `${a.note ? `<div class="callout" style="margin-bottom:14px"><span><strong>${esc(a.note)}</strong> ${a.kind === 'patch' ? (c.failed ? "Check the failed jobs' output, then start a new deployment for the remaining endpoints." : 'Start a new deployment for them, or leave them to the next scheduled run.') : "Check the failed jobs' output, then start a new update for the remaining endpoints."}</span></div>` : ''}${progressBar(c, a.total)}${wave}
      <div class="stat-row" style="margin-top:16px">${['succeeded', 'failed', 'running', 'queued', ...(ro ? ['pending'] : []), 'expired', 'cancelled'].map((s) => `<div class="stat ${c[s] ? '' : 'zero'}"><div class="value">${c[s] || 0}</div><div class="label">${statusPill(s)}</div></div>`).join('')}</div>`;
    $$('#a-filter button').forEach((b) => { $('b', b).textContent = b.dataset.f ? (c[b.dataset.f] || 0) : a.total; });
    $('#a-cancel').hidden = !c.queued && !c.pending;
    $('#a-left').hidden = !a.left_out;
    $('#a-left').innerHTML = a.left_out ? `<h2>Left out</h2><p class="muted">These were available but not installed by this action.</p>${leftOutHTML(a.left_out)}` : '';
    lastJobs = jobs;
    drawJobs(jobs);
  }, 3000);

  var lastJobs;
  function drawJobs(jobs) {
    const rows = jobs.filter((j) => !filter || j.status === filter);
    $('#a-jobs').innerHTML = rows.length ? rows.map((j) => `<tr>
      <td><a class="name" href="#/endpoints/${esc(j.endpoint_id)}">${esc(j.hostname)}</a>${j.params?.packages ? `<div class="faint small">${esc(j.params.packages.slice(0, 6).join(', '))}${j.params.packages.length > 6 ? '…' : ''}</div>` : ''}</td>
      <td>${statusPill(j.status)}${isChecking(j) ? `<div class="faint small">${esc(checkText(j))}</div>` : ''}</td><td class="faint nowrap hide-sm">${j.started_at ? fmtTime(j.started_at) : '–'}</td><td class="faint nowrap hide-sm">${j.finished_at ? fmtTime(j.finished_at) : '–'}</td>
      <td class="right"><button class="btn btn-sm btn-row" data-job="${j.id}" type="button">Output</button></td></tr>`).join('')
      : '<tr><td colspan="5"><div class="empty">No jobs in this state.</div></td></tr>';
  }
}

// ---------------------------------------------------------------- settings
function viewSettings(el) {
  el.innerHTML = `<div class="band"><div class="page-head"><h1>Settings</h1></div></div><div class="body" id="s-body"><div class="muted">Loading…</div></div>`;
  const draw = (s) => {
    const command = (label, cmd) => `<div><div class="field-label">${label}</div><div class="copy-field"><code>${esc(cmd)}</code>${copyButton(cmd)}</div></div>`;
    $('#s-body').innerHTML = `
      <section class="section">
        <div><h2>Deploy the agent</h2><p class="muted">Run one of these on the machine you want to manage. The agent installs as a service, enrolls, and appears under Endpoints within seconds.</p></div>
        <div class="stack">
          ${s.agents.length ? '' : `<div class="callout"><span>No agent binaries found in <code>${esc(s.agents_dir)}</code>. Build them with <code>make agents</code> (or set <code>--agents-dir</code>) before running the installers.</span></div>`}
          ${s.outdated_agents ? `<div class="callout"><span><strong>${s.outdated_agents} endpoint${s.outdated_agents === 1 ? '' : 's'}</strong> run${s.outdated_agents === 1 ? 's' : ''} a different agent build than this server distributes.</span><button class="btn btn-sm btn-primary" id="s-upd-agents" type="button">Update agents…</button></div>` : ''}
          ${command('Linux with apt, dnf or apk, as root', s.install.linux)}
          ${command('Linux without curl, such as minimal Alpine, as root', s.install.linux_wget)}
          ${command('Windows, in an elevated PowerShell', s.install.windows)}
          <dl class="kv small">
            <dt>Server URL</dt><dd><code>${esc(s.server_url)}</code> <span class="faint">(override with <code>--public-url</code>)</span></dd>
            <dt>Agent binaries</dt><dd>${s.agents.length ? s.agents.map((a) => `<a href="/download/${esc(a)}">${esc(a.replace(/^ranium-agent-/, ''))}</a>`).join(', ') : 'none'}</dd>
          </dl>
        </div>
      </section>
      <section class="section">
        <div><h2>Server updates</h2><p class="muted">Installs the latest Ranium release on this server. The console is unavailable for a few seconds while it restarts; endpoints reconnect on their own.</p></div>
        <div id="s-server" class="stack"><div class="muted">Loading…</div></div>
      </section>
      <section class="section">
        <div><h2>Enrollment token</h2><p class="muted">Agents present this once to enroll, then receive their own credential. Rotating it blocks new enrollments with the old token; enrolled agents are unaffected.</p></div>
        <div><div class="copy-field"><code>${esc(s.enroll_token)}</code>${copyButton(s.enroll_token)}<button class="btn btn-danger" id="s-rotate" type="button">Rotate…</button></div></div>
      </section>
      <section class="section">
        <div><h2>Notifications</h2><p class="muted">Push alerts to your iPhone, iPad or Mac with <a href="https://brrr.now" target="_blank" rel="noopener">brrr</a>. Hostnames and action names are sent through brrr's service.</p></div>
        <form id="s-notif" class="stack"></form>
      </section>
      <section class="section">
        <div><h2>Network devices</h2><p class="muted">Routers, access points and switches can't run an agent. An agent near them monitors them instead, and they appear under Endpoints.</p></div>
        <div id="s-connections" class="stack"><div class="muted">Loading…</div></div>
      </section>
      <section class="section">
        <div><h2>CVE matching</h2><p class="muted">Lists known vulnerabilities in installed packages, under <a href="#/software/cves">Software</a> and on each endpoint.</p></div>
        <div id="s-advisories" class="stack"></div>
      </section>
      <section class="section">
        <div><h2>Admin password</h2><p class="muted">At least 8 characters.</p></div>
        <form id="s-pw" class="stack pw-form">
          <label>Current password<input type="password" name="current" autocomplete="current-password" required></label>
          <label>New password<input type="password" name="new" autocomplete="new-password" minlength="8" required></label>
          <div class="form-error" id="s-pw-err"></div>
          <button class="btn" type="submit">Update password</button>
        </form>
      </section>`;
    drawNotifications(s.notifications);
    stopAdvisories();
    stopAdvisories = mountAdvisorySettings($('#s-advisories'));
    stopConnections();
    stopConnections = mountConnections($('#s-connections'));
    loadUpdate();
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
        e.target.reset(); $('#s-pw-err').textContent = ''; toast('Password updated. Other sessions were signed out.', 'ok');
      } catch (err) { $('#s-pw-err').textContent = err.message; }
    });
  };
  let stopUpdate = () => {}, stopAdvisories = () => {}, stopConnections = () => {};
  const loadUpdate = () => get('/api/server/update').then(drawUpdate).catch((e) => { const box = $('#s-server'); if (box) box.textContent = e.message; });
  const updating = (u) => u.state === 'requested' || u.state === 'running';
  const drawUpdate = (u) => {
    const box = $('#s-server');
    if (!box) return;
    if (updating(u)) { followUpdate(u); return; }
    const release = `<a href="${esc(u.url)}" target="_blank" rel="noopener">${esc(u.latest)}</a>`;
    const verdict = u.available ? '' : !u.checks ? 'Checking for updates is turned off.'
      : !u.latest ? (u.check_error ? '' : 'Not checked yet.')
        : u.comparable ? 'No newer release is available.' : `This build has no release number to compare. The latest release is ${release}.`;
    box.innerHTML = `
      ${u.state === 'failed' ? `<div class="callout"><span><strong>The last update failed.</strong> ${esc(u.message)}</span></div>${u.log ? `<details><summary>Update log</summary><pre class="output">${esc(u.log)}</pre></details>` : ''}` : ''}
      <dl class="kv">
        <dt>Installed</dt><dd><code>${esc(u.version)}</code></dd>
        ${u.available ? `<dt>Available</dt><dd>${release}${u.published_at ? ` <span class="faint">released ${esc(ago(u.published_at))}</span>` : ''}</dd>` : ''}
      </dl>
      ${verdict ? `<p class="muted">${verdict}</p>` : ''}
      ${u.available && !u.can_install ? `<div><div class="field-label">This server can't be updated from the console. Run this on it instead</div><div class="copy-field"><code>${esc(u.command)}</code>${copyButton(u.command)}</div></div>` : ''}
      <div class="form-error">${u.check_error ? esc(`The last check failed: ${u.check_error}`) : ''}</div>
      <div class="toolbar" style="margin:0">
        ${u.available && u.can_install ? `<button class="btn btn-primary" data-update type="button">Update to ${esc(u.latest)}…</button>` : ''}
        ${u.checks ? '<button class="btn" data-check type="button">Check for updates</button>' : ''}
        ${u.checked_at ? `<span class="faint small">Checked ${esc(ago(u.checked_at))}</span>` : ''}
      </div>`;
    const fail = (e) => { $('.form-error', box).textContent = e.message; };
    $('[data-check]', box)?.addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      try { drawUpdate(await post('/api/server/update/check')); } catch (err) { fail(err); }
      btn.disabled = false;
    });
    $('[data-update]', box)?.addEventListener('click', async () => {
      const one = u.agent_jobs === 1;
      const agents = u.agent_jobs ? `<br><br><strong>${plural(u.agent_jobs, 'agent update')} ${one ? "hasn't" : "haven't"} finished.</strong> The new release brings a new agent build, so ${one ? 'it' : 'they'} will probably fail and need starting again.` : '';
      if (!(await confirmModal(`Update to ${esc(u.latest)}`, `The server restarts on the new version. If that doesn't start, the current one is put back. Your data and settings are kept.${agents}`, 'Update'))) return;
      try { drawUpdate(await post('/api/server/update')); } catch (err) { fail(err); }
    });
  };
  // Follow an update through the restart, then load the new console.
  const followUpdate = (first) => {
    stopUpdate();
    $('#s-server').innerHTML = `<div>${icon('busy', 'spin')} <span data-step></span></div><pre class="output" hidden></pre>`;
    const step = (text) => { const s = $('#s-server [data-step]'); if (s && s.textContent !== text) s.textContent = text; };
    const show = (u) => {
      step(u.state === 'requested' ? 'Starting the update…' : 'Installing the update…');
      const pre = $('#s-server pre');
      if (pre && u.log) { pre.hidden = false; pre.textContent = u.log; pre.scrollTop = pre.scrollHeight; }
    };
    show(first);
    let gone = false;
    const stop = poller(async () => {
      let u;
      try { u = await get('/api/server/update'); } catch (e) {
        if (e.message !== 'Signed out') step('Waiting for the server to come back…');
        return;
      }
      if (gone) return;
      if (u.version !== first.version) { stopUpdate(); location.reload(); return; }
      if (updating(u)) { show(u); return; }
      stopUpdate();
      drawUpdate(u);
    }, 2000);
    stopUpdate = () => { gone = true; stop(); };
  };
  const drawNotifications = (n) => {
    const form = $('#s-notif');
    form.innerHTML = `
      ${n.last_error ? `<div class="callout"><span><strong>The last notification failed:</strong> ${esc(n.last_error)}</span></div>` : ''}
      <label>Webhook<input type="password" name="webhook" autocomplete="off" spellcheck="false" ${n.configured ? '' : 'required'}
        placeholder="${n.configured ? `Connected, ends in ${esc(n.webhook_hint)}. Paste another to replace it` : 'https://api.brrr.now/v1/…, from the brrr app'}"></label>
      <div><div class="field-label">Notify me about</div><div class="radio-cards">
        ${n.events.map((ev) => `<label class="radio-card"><input type="checkbox" name="${esc(ev.key)}" ${ev.enabled ? 'checked' : ''}><div>${esc(ev.label)}<small>${esc(ev.description)}${ev.key === 'endpoint_offline' && n.offline_muted ? `. <a href="#/endpoints?filter=alerts-off">Turned off for ${plural(n.offline_muted, 'endpoint')}</a>` : ''}</small></div></label>`).join('')}
      </div></div>
      <label class="inline">Report an endpoint offline after <input type="number" name="offline_minutes" min="1" max="1440" required value="${n.offline_minutes}" style="width:80px"> minutes</label>
      ${n.links ? '' : '<p class="muted small">Start the server with <code>--public-url</code> to have notifications open the console when tapped.</p>'}
      <div class="form-error"></div>
      <div class="toolbar" style="margin:0">
        <button class="btn btn-primary" type="submit">${n.configured ? 'Save' : 'Connect'}</button>
        ${n.configured ? `<button class="btn" data-test type="button">Send a test</button><button class="btn btn-danger" data-off type="button">Disconnect…</button>` : ''}
        ${n.last_sent ? `<span class="faint small">Last sent ${esc(ago(n.last_sent))}</span>` : ''}
      </div>`;
    const fail = (e) => { $('.form-error', form).textContent = e.message; };
    form.onsubmit = async (e) => {
      e.preventDefault();
      const events = Object.fromEntries(n.events.map((ev) => [ev.key, form.elements[ev.key].checked]));
      try {
        drawNotifications(await api('PUT', '/api/settings/notifications', {
          webhook: form.elements.webhook.value, events, offline_minutes: Number(form.elements.offline_minutes.value),
        }));
        toast(n.configured ? 'Notification settings saved' : 'Connected. Send a test to check it', 'ok');
      } catch (err) { fail(err); }
    };
    $('[data-test]', form)?.addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      $('.form-error', form).textContent = '';
      try { await post('/api/settings/notifications/test'); toast('Test notification sent', 'ok'); } catch (err) { fail(err); }
      btn.disabled = false;
    });
    $('[data-off]', form)?.addEventListener('click', async () => {
      if (!(await confirmModal('Disconnect brrr', 'Notifications stop until you add a webhook again.', 'Disconnect', true))) return;
      try { drawNotifications(await api('DELETE', '/api/settings/notifications')); toast('Notifications disconnected', 'ok'); } catch (err) { fail(err); }
    });
  };
  get('/api/settings').then(draw).catch((e) => { $('#s-body').textContent = e.message; });
  return () => { stopUpdate(); stopAdvisories(); stopConnections(); };
}

// ---------------------------------------------------------------- boot
function showLogin() {
  if (current && current.cleanup) current.cleanup();
  current = null;
  trackers.forEach((dismiss) => dismiss());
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
