// Devices monitored through an agent: the connection dialog, the list under
// Settings and the interfaces on an endpoint's page. app.js passes in its helpers.
import { lineChart } from './chart.js';

export function deviceViews({ $, $$, esc, api, get, post, ago, fmtTime, fmtRate, plural, poller, toast, modal, confirmModal, icon, optionsHTML }) {
  const TYPES = {
    routeros: { label: 'MikroTik router or switch', short: 'MikroTik', address: 'e.g. 192.168.88.1', addressLabel: 'Address',
      help: `Needs RouterOS 7 with the <code>www-ssl</code> service on, and a user for Ranium. Its group needs the policies <code>read, api, rest-api</code> to monitor, plus <code>write, policy</code> to check for updates, plus <code>reboot</code> to install them or restart.` },
    unifi: { label: 'UniFi access points and switches', short: 'UniFi', address: 'e.g. 192.168.1.1', addressLabel: 'Address of the UniFi console or controller',
      help: 'Adds every device the controller manages. Needs UniFi Network 9 or later. Create the API key in UniFi Network under Settings → Control Plane → Integrations. An access point without a controller can be added with SNMP instead.' },
    snmp: { label: 'Other device with SNMP', short: 'SNMP', address: 'e.g. 192.168.1.20', addressLabel: 'Address',
      help: 'Turn on SNMP on the device and allow the agent chosen below to query it. Monitoring only.' },
  };
  const typeName = (t) => TYPES[t]?.short || t;

  function connectionModal({ connection: c, relays, onDone }) {
    const o = c?.options || {};
    const relay = c?.relay_id || relays.find((r) => r.online)?.id;
    const placeholder = c ? 'Unchanged' : '';
    modal({
      title: c ? `Edit ${c.name}` : 'Add a network device',
      body: relays.length ? `
        ${c ? '' : `<label>What to add<select name="type">${optionsHTML(Object.entries(TYPES).map(([k, t]) => [k, t.label]))}</select></label>`}
        <p class="muted" style="margin:0" data-help></p>
        <div class="grid g2">
          <label><span data-address-label>Address</span><input name="address" value="${esc(c?.address || '')}" autocomplete="off" spellcheck="false" required></label>
          <label>Name (optional)<input name="name" maxlength="200" value="${esc(c && c.name !== c.address ? c.name : '')}" autocomplete="off"></label>
        </div>
        <label>Connect from<select name="relay">${optionsHTML(relays.map((r) => [r.id, `${r.hostname}${r.online ? '' : ' (offline)'}`]), relay)}</select>
          <span class="faint" style="font-weight:400">The agent on this machine polls the device, so it must be able to reach it and be always on</span></label>
        <div data-for="snmp"><label>SNMP version<select name="snmp">${optionsHTML([['2', 'v2c, with a community'], ['3', 'v3, with a login']])}</select></label></div>
        <div data-for="routeros v3" class="grid g2">
          <label>Username<input name="username" autocomplete="off" spellcheck="false" placeholder="${placeholder}"></label>
          <label>Password<input name="password" type="password" autocomplete="new-password" placeholder="${placeholder}"></label></div>
        <div data-for="v3"><label>Encryption password<input name="privacy" type="password" autocomplete="new-password" placeholder="${placeholder}"><span class="faint" style="font-weight:400">AES. Leave empty if the device doesn't encrypt. The login uses SHA</span></label></div>
        <div data-for="v2"><label>Community<input name="community" type="password" autocomplete="off" placeholder="${placeholder}"><span class="faint" style="font-weight:400">Sent unencrypted: use v3 if the device supports it</span></label></div>
        <div data-for="unifi" class="grid g2"><label>API key<input name="api_key" type="password" autocomplete="off" placeholder="${placeholder}"></label>
          <label>Site (optional)<input name="site" value="${esc(o.site || '')}" autocomplete="off"><span class="faint" style="font-weight:400">All sites if empty</span></label></div>
        <div data-for="routeros snmp"><label>Interface to chart as its traffic (optional)<input name="traffic" value="${esc(o.traffic_interface || '')}" placeholder="The one with the default route" autocomplete="off" spellcheck="false"></label></div>
        <div data-for="routeros unifi"><label class="radio-card"><input type="checkbox" name="allow" ${o.allow_changes ? 'checked' : ''}><div><span data-allow></span><small>When off, Ranium only reads from it.</small></div></label></div>
        <p class="faint small" style="margin:0">Credentials are encrypted for the chosen agent. The server can't read them back, so they have to be entered again if you change the address or the agent.</p>
        <div class="form-error"></div>`
        : '<p style="margin:0">Devices are monitored through an agent that can reach them. No agent here can do that yet: <a href="#/settings" data-close>install one</a> on an always-on machine in the same network, or update an existing agent.</p>',
      foot: `<button class="btn" data-close type="button">Cancel</button>${relays.length ? `<button class="btn btn-primary" data-go type="button">${c ? 'Save' : 'Add'}</button>` : ''}`,
      onMount: (el, close) => {
        if (!relays.length) return;
        const f = (n) => $(`[name=${n}]`, el);
        const type = () => c?.type || f('type').value;
        const sync = () => {
          const t = type(), on = [t, ...(t === 'snmp' ? [`v${f('snmp').value}`] : [])];
          $$('[data-for]', el).forEach((x) => { x.hidden = !x.dataset.for.split(' ').some((k) => on.includes(k)); });
          $('[data-help]', el).innerHTML = TYPES[t].help;
          $('[data-address-label]', el).textContent = TYPES[t].addressLabel;
          f('address').placeholder = TYPES[t].address;
          $('[data-allow]', el).textContent = t === 'unifi' ? 'Allow restarts' : 'Allow updates and restarts';
        };
        f('type')?.addEventListener('change', sync);
        f('snmp').addEventListener('change', sync);
        sync();
        const go = $('[data-go]', el);
        go.addEventListener('click', async () => {
          const t = type(), v = (n) => f(n).value;
          const cred = { routeros: () => ({ username: v('username'), password: v('password') }), unifi: () => ({ api_key: v('api_key') }),
            snmp: () => (v('snmp') === '2' ? { community: v('community') } : { username: v('username'), password: v('password'), privacy: v('privacy') }) }[t]();
          const entered = Object.values(cred).some(Boolean);
          const req = { type: t, name: v('name'), address: v('address'), relay_id: v('relay'),
            options: { allow_changes: f('allow').checked, traffic_interface: v('traffic'), site: v('site') }, credentials: c && !entered ? undefined : cred };
          go.disabled = true;
          try {
            await (c ? api('PUT', `/api/connections/${c.id}`, req) : post('/api/connections', req));
            close();
            toast(c ? 'Connection saved' : 'Added. It appears under Endpoints once the agent has reached it', 'ok');
            onDone();
          } catch (e) { $('.form-error', el).textContent = e.message; go.disabled = false; }
        });
        if (!c) f('address').focus();
      },
    });
  }

  // Opens the dialog for a new connection from any page.
  async function addDevice(onDone = () => {}) {
    try { connectionModal({ relays: (await get('/api/connections')).relays, onDone }); } catch (e) { toast(e.message, 'error'); }
  }

  function state(c) {
    if (!c.relay) return ['critical', 'The agent it was monitored from is gone. Edit it to choose another one.'];
    if (!c.relay_online) return ['warning', `The agent on ${c.relay} is offline.`];
    if (!c.checked_at) return ['', 'Connecting…'];
    if (c.error) return ['critical', c.error];
    return ['good', `Connected, ${plural(c.devices, 'device')} online`];
  }

  // The list under Settings. Returns its cleanup.
  function mountConnections(box) {
    let data = null;
    const draw = () => {
      const html = `
        ${data.connections.length ? `<div class="table-wrap"><table><thead><tr><th>Connection</th><th>Status</th><th class="hide-sm">Monitored from</th><th></th></tr></thead><tbody>
        ${data.connections.map((c) => { const [tone, text] = state(c); return `<tr><td><strong>${esc(c.name)}</strong><div class="faint small">${esc(typeName(c.type))}${c.name !== c.address ? `, ${esc(c.address)}` : ''}${c.options.allow_changes ? ', updates and restarts allowed' : ''}</div></td>
          <td class="wrap">${tone === 'critical' || tone === 'warning' ? `<span class="badge ${tone}">${tone === 'critical' ? 'Problem' : 'Waiting'}</span> ` : ''}${tone === 'good' ? `<span class="pill"><span class="dot good"></span>${esc(text)}</span>` : esc(text)}
            ${c.endpoints.length ? `<div class="faint small">${c.endpoints.slice(0, 8).map((e) => `<a href="#/endpoints/${esc(e.id)}">${esc(e.hostname)}</a>`).join(', ')}${c.endpoints.length > 8 ? ` and ${c.endpoints.length - 8} more` : ''}</div>` : ''}
            ${/^[0-9a-f]{64}$/.test(c.certificate) ? `<div class="faint small" title="SHA-256 ${esc(c.certificate)}">Self-signed certificate ${esc(c.certificate.slice(0, 16))}…, accepted on first connection</div>` : ''}</td>
          <td class="hide-sm">${esc(c.relay || '–')}</td>
          <td class="right nowrap"><button class="btn btn-sm btn-row" data-edit="${esc(c.id)}" type="button">Edit…</button> <button class="btn btn-sm btn-row btn-danger" data-remove="${esc(c.id)}" type="button">Remove…</button></td></tr>`; }).join('')}</tbody></table></div>` : ''}
        <div class="toolbar" style="margin:0"><button class="btn" data-add type="button">Add a device…</button></div>`;
      if (box.dataset.html !== html) { box.innerHTML = html; box.dataset.html = html; }
    };
    const load = async () => { data = await get('/api/connections'); if (box.isConnected) draw(); };
    const reload = () => load().catch((e) => toast(e.message, 'error'));
    box.addEventListener('click', async (ev) => {
      const b = ev.target.closest('button');
      if (!b || !data) return;
      if ('add' in b.dataset) connectionModal({ relays: data.relays, onDone: reload });
      if (b.dataset.edit) connectionModal({ connection: data.connections.find((c) => c.id === b.dataset.edit), relays: data.relays, onDone: reload });
      if (b.dataset.remove) {
        const c = data.connections.find((x) => x.id === b.dataset.remove);
        const n = c.endpoints.length;
        if (!(await confirmModal('Remove connection', `Remove <strong>${esc(c.name)}</strong>${n ? `, ${n === 1 ? 'its endpoint' : `its ${n} endpoints`} and their history` : ''}? Nothing is changed on the device.`, 'Remove', true))) return;
        try { await api('DELETE', `/api/connections/${c.id}`); toast('Connection removed', 'ok'); } catch (e) { toast(e.message, 'error'); }
        reload();
      }
    });
    return poller(load, 4000);
  }

  const speed = (n) => (!n ? '' : n >= 1e9 ? `${n / 1e9} Gbit/s` : `${Math.round(n / 1e6)} Mbit/s`);

  // The interfaces panel on an endpoint's page. update() takes the endpoint,
  // refresh() reloads the chart for a time range in seconds.
  function mountInterfaces(box, id) {
    let picked = '', range = 3600, asked = 0;
    box.innerHTML = `<div class="card-head"><h2>Interfaces</h2></div>
      <div class="chart-title"><strong data-name></strong><span class="legend"><span><i style="background:var(--series-1)"></i>Received</span><span><i style="background:var(--series-2)"></i>Sent</span></span></div><div data-chart></div>
      <div class="table-wrap" style="margin-top:18px"><table><thead><tr><th>Interface</th><th>State</th><th class="right">Received</th><th class="right">Sent</th><th class="right hide-sm">Errors</th><th class="hide-md">MAC address</th></tr></thead><tbody></tbody></table></div>`;
    const chart = async () => {
      if (!picked) return;
      const n = ++asked;
      const r = await get(`/api/endpoints/${id}/interface-metrics?name=${encodeURIComponent(picked)}&range=${range}`);
      if (n !== asked || !box.isConnected) return;
      $('[data-name]', box).textContent = picked;
      lineChart($('[data-chart]', box), r.points, [{ key: 'rx', label: 'Received', color: 'var(--series-1)' }, { key: 'tx', label: 'Sent', color: 'var(--series-2)' }], { range, height: 170, format: fmtRate, area: false });
    };
    const mark = () => $$('tbody tr', box).forEach((tr) => {
      tr.classList.toggle('sel', tr.dataset.if === picked);
      $('button', tr).setAttribute('aria-pressed', tr.dataset.if === picked);
    });
    $('tbody', box).addEventListener('click', (ev) => {
      const tr = ev.target.closest('[data-if]');
      if (!tr) return;
      picked = tr.dataset.if;
      mark();
      chart().catch((e) => toast(e.message, 'error'));
    });
    return {
      update(ifs) {
        box.hidden = !ifs.length;
        if (!ifs.length) return;
        const first = !picked;
        if (!ifs.some((f) => f.name === picked)) picked = (ifs.find((f) => f.traffic) || ifs.find((f) => f.up) || ifs[0]).name;
        const focused = document.activeElement?.closest?.('[data-if]')?.dataset.if;
        $('tbody', box).innerHTML = ifs.map((f) => `<tr class="clickable" data-if="${esc(f.name)}">
          <td><button class="btn-link name" type="button" title="Show its traffic">${esc(f.name)}</button>${f.traffic ? ' <span class="tag">Uplink</span>' : ''}${f.comment || f.type ? `<div class="faint small">${esc([f.comment, f.type].filter(Boolean).join(', '))}</div>` : ''}</td>
          <td class="nowrap">${f.disabled ? '<span class="faint">Turned off</span>' : f.up ? `<span class="pill"><span class="dot good"></span>Up</span>${f.speed ? `<div class="faint small">${speed(f.speed)}</div>` : ''}` : '<span class="pill faint"><span class="dot"></span>Down</span>'}</td>
          <td class="num right nowrap">${f.up ? fmtRate(f.rx_bps) : '–'}</td><td class="num right nowrap">${f.up ? fmtRate(f.tx_bps) : '–'}</td>
          <td class="num right hide-sm">${f.errors || 0}</td><td class="mono faint hide-md">${esc(f.mac || '–')}</td></tr>`).join('');
        mark();
        if (focused) $$('[data-if]', box).find((x) => x.dataset.if === focused)?.querySelector('button').focus();
        if (first) chart().catch(() => {});
      },
      refresh(r) { range = r; return chart(); },
    };
  }

  return { addDevice, mountConnections, mountInterfaces, connectionType: typeName };
}
