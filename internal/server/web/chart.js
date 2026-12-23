// Minimal SVG time-series chart: thin lines, recessive grid, crosshair tooltip.
// Gaps in the data (agent offline) are drawn as gaps, never interpolated.

const NS = 'http://www.w3.org/2000/svg';
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function niceMax(v) {
  if (v <= 0) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

function timeLabel(ts, range) {
  const d = new Date(ts * 1000);
  if (range > 2 * 86400) return d.toLocaleDateString(undefined, { weekday: 'short', day: 'numeric' });
  return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
}

/**
 * @param {HTMLElement} host
 * @param {{ts:number}[]} points
 * @param {{key:string,label:string,color:string}[]} series
 * @param {{range:number,max?:number,unit?:string,format?:(n:number)=>string,height?:number,area?:boolean}} opt
 */
export function lineChart(host, points, series, opt) {
  if (!host) return;
  const draw = () => render(host, points, series, opt);
  draw();
  if (!host._ro) {
    let w = host.clientWidth;
    host._ro = new ResizeObserver(() => { if (host.clientWidth !== w) { w = host.clientWidth; host._redraw(); } });
    host._ro.observe(host);
  }
  host._redraw = draw;
}

function render(host, allPoints, series, opt) {
  const H = opt.height || 180;
  const W = Math.max(200, host.clientWidth || 400);
  const pad = { l: 44, r: 8, t: 8, b: 22 };
  const fmt = opt.format || ((v) => `${Math.round(v)}${opt.unit || ''}`);
  const now = Date.now() / 1000;
  const x0 = now - opt.range, x1 = now;
  // The first bucket can start before the visible window.
  const points = allPoints.filter((p) => p.ts >= x0);
  const bucket = Math.max(opt.range / 120, 30);
  const dataMax = Math.max(0, ...points.flatMap((p) => series.map((s) => p[s.key] || 0)));
  const yMax = opt.max ?? niceMax(dataMax * 1.1);
  const X = (t) => pad.l + ((t - x0) / (x1 - x0)) * (W - pad.l - pad.r);
  const Y = (v) => pad.t + (1 - Math.min(v, yMax) / yMax) * (H - pad.t - pad.b);

  host.classList.add('chart');
  if (!points.length) {
    host.innerHTML = `<div class="empty" style="height:${H}px;display:grid;place-items:center;padding:0">No data for this period</div>`;
    return;
  }

  let svg = `<svg viewBox="0 0 ${W} ${H}" height="${H}" role="img" aria-label="${esc(series.map((s) => s.label).join(', '))} over time">`;
  // Grid + y labels (0, 50%, 100% of the scale).
  for (const f of [0, 0.5, 1]) {
    const y = Y(yMax * f);
    svg += `<line class="gridline" x1="${pad.l}" x2="${W - pad.r}" y1="${y}" y2="${y}"/>`;
    svg += `<text class="axis-label" x="${pad.l - 6}" y="${y + 4}" text-anchor="end">${esc(fmt(yMax * f))}</text>`;
  }
  // X labels, as many as fit.
  const ticks = W < 340 ? 2 : W < 480 ? 3 : 5;
  for (let i = 0; i <= ticks; i++) {
    const t = x0 + ((x1 - x0) * i) / ticks;
    const anchor = i === 0 ? 'start' : i === ticks ? 'end' : 'middle';
    svg += `<text class="axis-label" x="${X(t)}" y="${H - 5}" text-anchor="${anchor}">${esc(timeLabel(t, opt.range))}</text>`;
  }
  // Series: split into runs wherever samples are missing.
  const runs = [];
  let run = [];
  points.forEach((p, i) => {
    if (i && p.ts - points[i - 1].ts > bucket * 2.5) { runs.push(run); run = []; }
    run.push(p);
  });
  runs.push(run);
  const useArea = opt.area !== false && series.length === 1;
  for (const s of series) {
    for (const r of runs) {
      if (!r.length) continue;
      const pts = r.map((p) => `${X(p.ts).toFixed(1)},${Y(p[s.key] || 0).toFixed(1)}`);
      if (r.length === 1) {
        svg += `<circle cx="${X(r[0].ts)}" cy="${Y(r[0][s.key] || 0)}" r="2.5" style="fill:${s.color}"/>`;
        continue;
      }
      if (useArea) {
        svg += `<path class="area" style="fill:${s.color}" d="M${X(r[0].ts)},${Y(0)}L${pts.join('L')}L${X(r[r.length - 1].ts)},${Y(0)}Z"/>`;
      }
      svg += `<path class="line" style="stroke:${s.color}" d="M${pts.join('L')}"/>`;
    }
  }
  svg += `<g class="hover" visibility="hidden"><line class="crosshair" y1="${pad.t}" y2="${H - pad.b}"/>${series.map((s) => `<circle class="hover-dot" r="4" style="fill:${s.color}"/>`).join('')}</g>`;
  svg += `<rect x="${pad.l}" y="0" width="${W - pad.l - pad.r}" height="${H}" fill="transparent" class="hit"/></svg>`;
  host.innerHTML = svg;

  const el = host.querySelector('svg');
  const g = el.querySelector('.hover');
  const tip = document.getElementById('tooltip');
  const hit = el.querySelector('.hit');
  hit.addEventListener('mousemove', (ev) => {
    const rect = el.getBoundingClientRect();
    const mx = ((ev.clientX - rect.left) / rect.width) * W;
    let best = points[0], bd = Infinity;
    for (const p of points) { const d = Math.abs(X(p.ts) - mx); if (d < bd) { bd = d; best = p; } }
    if (bd > 40) { g.setAttribute('visibility', 'hidden'); tip.hidden = true; return; }
    const x = X(best.ts);
    g.setAttribute('visibility', 'visible');
    g.querySelector('line').setAttribute('x1', x);
    g.querySelector('line').setAttribute('x2', x);
    g.querySelectorAll('circle').forEach((c, i) => { c.setAttribute('cx', x); c.setAttribute('cy', Y(best[series[i].key] || 0)); });
    tip.innerHTML = `<div class="t">${esc(new Date(best.ts * 1000).toLocaleString())}</div>${series.map((s) => `<div class="r"><span><i style="background:${s.color}"></i>${esc(s.label)}</span><b>${esc(opt.format ? opt.format(best[s.key] || 0) : `${(best[s.key] || 0).toFixed(1)}${opt.unit || ''}`)}</b></div>`).join('')}`;
    tip.hidden = false;
    const tx = Math.min(window.innerWidth - tip.offsetWidth - 8, ev.clientX + 14);
    tip.style.left = `${tx}px`;
    tip.style.top = `${ev.clientY - tip.offsetHeight - 10}px`;
  });
  hit.addEventListener('mouseleave', () => { g.setAttribute('visibility', 'hidden'); tip.hidden = true; });
}
