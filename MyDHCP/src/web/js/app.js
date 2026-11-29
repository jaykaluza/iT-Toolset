/* My DHCP front end. No external libraries. Talks to the local PowerShell server (api/...),
   or shows built-in sample data (demo mode) when that server is not reachable. */
(() => {
'use strict';

/* ---------------------------------------------------------------- helpers */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const tip = t => `data-tip="${esc(t)}"`;
const enc = encodeURIComponent;
const fmt = iso => iso ? new Date(iso).toLocaleString() : '-';
const hm = iso => iso ? new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '-';
function rel(iso) {
  if (!iso) return '-';
  const ms = new Date(iso).getTime() - Date.now(), a = Math.abs(ms);
  const d = Math.floor(a / 864e5), h = Math.floor(a % 864e5 / 36e5), m = Math.floor(a % 36e5 / 6e4);
  const s = d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
  return ms >= 0 ? `in ${s}` : `${s} ago`;
}
const sum = (a, f) => a.reduce((t, x) => t + (f(x) || 0), 0);

/* ---------------------------------------------------------------- explanations (hover text) */
const AUDIT = {
  0: ['Log started', 'The DHCP service opened a new audit log file, usually at midnight or after a restart. Not a problem.'],
  1: ['Service started', 'The DHCP Server service started.'],
  2: ['Service stopped', 'The DHCP Server service stopped. If you did not do this, investigate. Clients cannot get new leases from this server (the failover partner can still answer).'],
  10: ['New lease', 'A client received an address it did not have before, or its old lease had expired.'],
  11: ['Lease renewed', 'A client extended the lease it already has. Normal and frequent: clients renew at 50% of the lease time.'],
  12: ['Lease released', 'A client gave its address back, for example at shutdown or with ipconfig /release.'],
  13: ['Address in use (conflict)', 'The address the server wanted to give is already used by another device, often one with a static IP inside the scope. Add it to an exclusion range or give it a reservation.'],
  14: ['Cannot lease: scope full', 'The scope has no free addresses left. Shorten the lease time, enlarge the range, or remove stale leases.'],
  15: ['Request denied', 'The server refused the client, for example because of a MAC filter, a policy, or a request for an address outside the client\'s subnet.'],
  16: ['Lease deleted', 'A lease was removed from the database (by cleanup or by an administrator).'],
  17: ['Lease expired', 'A lease ran out and the address went back to the pool.'],
  18: ['Lease expired and deleted', 'An expired lease was removed from the database.'],
  24: ['Cleanup started', 'The scheduled housekeeping task started removing expired leases.'],
  25: ['Cleanup statistics', 'Result of the housekeeping task: how many leases were cleaned.'],
  30: ['DNS update requested', 'The server asked DNS to create or update the A and PTR records for a client.'],
  31: ['DNS update failed', 'DNS refused or could not process the update. Check DNS is running, secure updates, and the DNS credentials set on the DHCP server. The DnsRegError column has the code.'],
  32: ['DNS update successful', 'The DNS records for the client were created or updated.']
};
const WINEVT = {
  1041: 'DHCP is not serving clients because no network interface has a static IPv4 address. Give the server a static IP.',
  1044: 'The server checked Active Directory, found it is authorized, and is serving clients.',
  1046: 'The server is NOT authorized in Active Directory and has stopped serving clients. Authorize it with the DHCP console or Add-DhcpServerInDC.',
  6272: 'NPS granted a device access to the network (802.1X certificate or MAC authentication).',
  6273: 'NPS denied a device access. The switch may place it in a restricted network if one is configured. Open the event for the reason code.'
};
function explain(item) {
  const id = Number(item.id);
  if (item.source === 'Audit log') {
    if (AUDIT[id]) return AUDIT[id][1];
    if (id >= 50 && id <= 64) return 'Authorization and rogue-server detection: the server checked Active Directory for permission to serve clients, or looked for other DHCP servers.';
    return 'Audit log record. See the Help page for the list of IDs.';
  }
  if (WINEVT[id]) return WINEVT[id];
  if (item.source === 'DHCP Client') return 'A message from the DHCP Client service on this PC: what it sent (Discover), what it received (Offer, Ack) or why it failed.';
  if (item.source === 'DHCP Server') return 'An event from the DHCP Server service: configuration, scope, DNS, failover or filter activity. Read the message text for details.';
  return 'Windows event. Read the message for details.';
}
const TIPS = {
  adapter: 'The network adapter (network card) on this PC.', mac: 'Hardware (MAC) address of the adapter. DHCP identifies a client by this.',
  dhcpEnabled: 'Yes: the adapter asks DHCP for its address. No: it uses a fixed (static) address.',
  ip: 'The IP address this PC is using.', mask: 'The subnet mask defines which addresses are on the same local network.',
  gateway: 'The router this PC sends traffic to when the destination is outside the local network.',
  dns: 'The DNS servers this PC asks to turn names into addresses.',
  dhcpServer: 'The DHCP server that gave this PC its address. It should be one of your authorized servers.',
  obtained: 'When this lease was granted or last renewed.', expires: 'When the lease ends. Before then the PC will ask to renew.',
  scope: 'A scope is a range of addresses that a DHCP server hands out for one network.', range: 'First and last address of the range the scope can give out.',
  state: 'Active: the scope is handing out addresses. InActive: it is turned off.', lease: 'How long an address is lent before the client must renew.',
  inuse: 'Addresses currently leased or reserved.', free: 'Addresses still available to give out.', usage: 'Percent of the scope in use. Above 80% needs attention; 100% means new devices get nothing.',
  host: 'The name the device reported to DHCP.', type: 'DHCP: a normal lease. Reservation: a fixed address for one MAC.',
  source: 'Which log this record came from.', level: 'Information is normal. Warning and Error need a look.', category: 'What kind of activity this is (lease, renew, DNS and so on).',
  id: 'The event ID. Hover over it, or open the row, for an explanation.', summary: 'Short description of what happened.', time: 'When it happened (your local time).',
  reach: 'Whether the server answers a ping. A server that blocks ping may show as No while still working.',
  serverId: 'The address of the DHCP server that sent this offer.', offered: 'The address this server offered to a new client.',
  auth: 'Authorized: listed in Active Directory as an allowed DHCP server. Unrecognized: not in that list. It may be a rogue server (a router, a VM, or an attacker).',
  router: 'The default gateway this offer tells clients to use. A wrong router is a sign of a rogue server.',
  relationship: 'A failover relationship pairs two servers so one can take over for the other.', mode: 'Load balance: both servers answer. Hot standby: one is active, one waits.',
  fstate: 'Normal is healthy. Communication interrupted: the servers cannot talk. Partner down: one server took over alone.',
  mclt: 'Maximum Client Lead Time: how long one server may lend beyond what its partner knows. It also sets how soon a survivor can take over.',
  counter: 'A live performance counter from the DHCP server.'
};
const CATTIP = {
  Lease: 'A new address was given out.', Renew: 'A client extended its lease.', Release: 'A client returned its address.',
  Conflict: 'Two devices tried to use one address.', Capacity: 'The pool is full or nearly full.', Denied: 'The server refused a client.',
  Cleanup: 'Housekeeping of old leases.', DNS: 'Name registration in DNS.', Authorization: 'Active Directory authorization or rogue detection.',
  Service: 'The DHCP service started, stopped or changed state.', 'Network access': 'A network access decision from NPS (802.1X or MAC).',
  Client: 'Activity on this PC\'s DHCP client.', Failover: 'Failover relationship activity.', Other: 'Other event.'
};
const levelClass = l => ({ Error: 'err', Critical: 'err', Warning: 'warn' }[l] || 'info');
const levelTip = l => ({ Error: 'Error: something failed.', Critical: 'Critical: a serious failure.', Warning: 'Warning: needs a look.' }[l] || 'Information: normal activity.');

/* ---------------------------------------------------------------- state */
const hash = new URLSearchParams(location.hash.replace(/^#/, ''));
const state = {
  live: false, token: hash.get('token') || '', page: hash.get('page') || 'dashboard', server: '', servers: [], hours: 24,
  timer: null, capTimer: null, capTried: false, managed: false, knownSet: new Set(), dashAd: null, cap: { packets: [], last: 0, running: false, errors: [] }, capf: { type: '', q: '', rogue: false }, renderId: 0, method: 'builtin', scanAdapter: '', scanner: null, installOut: '', scope: '', leaseQ: '', leaseState: '', discover: null, renewOut: '',
  act: { src: { audit: true, server: true, client: true, system: true, nps: true }, cat: '', level: '', q: '' },
  rows: {}
};

/* ---------------------------------------------------------------- data: live */
async function api(path, opts = {}) {
  const r = await fetch('api/' + path, {
    method: opts.method || 'GET', cache: 'no-store',
    headers: Object.assign({ 'X-MyDhcp-Token': state.token }, opts.body ? { 'Content-Type': 'application/json' } : {}),
    body: opts.body ? JSON.stringify(opts.body) : undefined
  });
  let j = {};
  try { j = await r.json(); } catch (e) { /* not JSON */ }
  if (!r.ok) throw new Error(j.error || r.statusText || 'Request failed');
  return j;
}
const liveData = {
  ping: () => api('ping'), client: () => api('client'), servers: () => api('servers'),
  discover: (m, a) => api('discover?method=' + enc(m || 'builtin') + (a ? '&adapter=' + enc(a) : '')),
  scanner: () => api('scanner'), capture: since => api('capture?since=' + (since || 0)),
  captureStart: a => api('capture-start', { method: 'POST', body: { adapter: a || '' } }), captureStop: () => api('capture-stop', { method: 'POST', body: {} }), installNmap: () => api('install-nmap', { method: 'POST', body: {} }),
  scopes: s => api('scopes?server=' + enc(s)), leases: (s, sc) => api('leases?server=' + enc(s) + (sc ? '&scope=' + enc(sc) : '')),
  failover: s => api('failover?server=' + enc(s)), stats: s => api('stats?server=' + enc(s)), counters: s => api('counters?server=' + enc(s)),
  activity: (s, h, src) => api(`activity?server=${enc(s)}&hours=${h}&sources=${src}`),
  renew: (alias, mode) => api('renew', { method: 'POST', body: { adapter: alias, mode } }),
  makers: macs => api('makers?macs=' + enc(macs)), names: ips => api('names?ips=' + enc(ips))
};

/* ---------------------------------------------------------------- data: demo (sample data) */
function makeDemo() {
  let demoNmap = false;
  const demoCap = { running: false, seq: 0, buf: [] };
  const demoStep = () => {
    if (Math.random() > 0.7) return;
    const mac = ('00155D01' + Math.floor(Math.random() * 65536).toString(16).padStart(4, '0')).toUpperCase(), xid = Math.floor(Math.random() * 4294967295).toString(16).toUpperCase().padStart(8, '0');
    const host = 'PC-' + String(Math.floor(Math.random() * 90) + 10).padStart(3, '0'), ip = '192.168.1.' + (60 + Math.floor(Math.random() * 150)), rogue = Math.random() < 0.25, renew = Math.random() < 0.5;
    const base = { xid, mac, hostname: host, vendor: 'MSFT 5.0', lease: '', mask: '', router: '', dns: '', domain: '', relay: '', message: '', clientIp: '', yourIp: '', requestedIp: '', serverId: '', authorized: null };
    const t0 = Date.now(), out = [];
    const P = (dt, o) => out.push(Object.assign({}, base, { time: new Date(t0 + dt).toISOString() }, o));
    if (renew) {
      P(0, { type: 'Request', from: 'client', src: ip, dst: '192.168.1.10', clientIp: ip });
      P(20, { type: 'Ack', from: 'server', src: '192.168.1.10', dst: ip, yourIp: ip, serverId: '192.168.1.10', lease: '8d00h00m00s', authorized: true });
    } else {
      P(0, { type: 'Discover', from: 'client', src: '0.0.0.0', dst: '255.255.255.255' });
      P(30, { type: 'Offer', from: 'server', src: '192.168.1.10', dst: '255.255.255.255', yourIp: ip, serverId: '192.168.1.10', lease: '8d00h00m00s', mask: '255.255.255.0', router: '192.168.1.1', dns: '192.168.1.10', domain: 'corp.example', authorized: true });
      if (rogue) P(45, { type: 'Offer', from: 'server', src: '192.168.1.250', dst: '255.255.255.255', yourIp: '192.168.1.199', serverId: '192.168.1.250', lease: '1d00h00m00s', mask: '255.255.255.0', router: '192.168.1.250', dns: '8.8.8.8', authorized: false });
      P(120, { type: 'Request', from: 'client', src: '0.0.0.0', dst: '255.255.255.255', requestedIp: ip, serverId: '192.168.1.10' });
      P(150, { type: 'Ack', from: 'server', src: '192.168.1.10', dst: '255.255.255.255', yourIp: ip, serverId: '192.168.1.10', lease: '8d00h00m00s', authorized: true });
    }
    out.forEach(p => { p.seq = ++demoCap.seq; demoCap.buf.push(p); });
    if (demoCap.buf.length > 2000) demoCap.buf.splice(0, demoCap.buf.length - 2000);
  };
  let seed = 20261123;
  const rnd = () => (seed = (seed * 1664525 + 1013904223) % 4294967296) / 4294967296;
  const now = Date.now(), H = 36e5, D = 864e5;
  const adapter = {
    alias: 'Ethernet', description: 'Intel(R) Ethernet Connection', mac: '00-15-5D-01-02-03', dhcpEnabled: true, ip: ['192.168.1.57'], mask: ['255.255.255.0'],
    gateway: ['192.168.1.1'], dns: ['192.168.1.10', '192.168.1.11'], dhcpServer: '192.168.1.10', status: 'Up',
    leaseObtained: new Date(now - 1 * D - 3 * H).toISOString(), leaseExpires: new Date(now + 7 * D - 3 * H).toISOString()
  };
  const servers = [{ name: 'dhcp1.corp.example', ip: '192.168.1.10', reachable: true }, { name: 'dhcp2.corp.example', ip: '192.168.1.11', reachable: true }];
  const scopes = [
    { scopeId: '192.168.1.0', name: 'LAN-192.168.1.0', state: 'Active', start: '192.168.1.50', end: '192.168.1.250', mask: '255.255.255.0', leaseHours: 192, inUse: 118, free: 112, pct: 51 },
    { scopeId: '192.168.99.0', name: 'Guest-LAN', state: 'Active', start: '192.168.99.50', end: '192.168.99.200', mask: '255.255.255.0', leaseHours: 0.5, inUse: 6, free: 145, pct: 4 },
    { scopeId: '192.168.50.0', name: 'Test-/29', state: 'Active', start: '192.168.50.1', end: '192.168.50.6', mask: '255.255.255.248', leaseHours: 24, inUse: 6, free: 0, pct: 100 }
  ];
  const leases = [];
  for (let i = 0; i < 34; i++) {
    const res = i % 9 === 0;
    leases.push({ ip: '192.168.1.' + (50 + i), scopeId: '192.168.1.0', mac: ('00155d01' + (10 + i).toString(16) + '00').slice(0, 12), hostname: (res ? 'printer-' : 'PC-') + String(i + 1).padStart(3, '0') + '.corp.example',
      state: res ? 'ActiveReservation' : 'Active', expires: new Date(now + (1 + rnd() * 7) * D).toISOString(), type: res ? 'Reservation' : 'DHCP' });
  }
  for (let i = 0; i < 4; i++) leases.push({ ip: '192.168.99.' + (50 + i), scopeId: '192.168.99.0', mac: 'a45e60c2110' + i, hostname: i % 2 ? '' : 'DESKTOP-4F2KQ' + i, state: 'Active', expires: new Date(now + 20 * 6e4).toISOString(), type: 'DHCP' });
  for (let i = 1; i <= 6; i++) leases.push({ ip: '192.168.50.' + i, scopeId: '192.168.50.0', mac: '0a0b0c0d0e0' + i, hostname: 'labvm' + i, state: 'Active', expires: new Date(now + 5 * H).toISOString(), type: 'DHCP' });
  const failover = [{ name: 'DHCP1-DHCP2-LB', primary: 'dhcp1.corp.example', secondary: 'dhcp2.corp.example', mode: 'LoadBalance', lbPercent: 50, role: '', reserve: '', state: 'Normal', mclt: '01:00:00', switchInterval: '01:00:00', auth: true, scopes: ['192.168.1.0', '192.168.99.0'] }];
  const stats = [['ServerStartTime', new Date(now - 12 * D).toISOString()], ['TotalScopes', 3], ['TotalAddresses', 408], ['AddressesInUse', 130], ['AddressesAvailable', 257], ['PercentageInUse', 31.9],
    ['Discovers', 1240], ['Offers', 1236], ['Requests', 2210], ['Acks', 2201], ['Naks', 3], ['Declines', 1], ['Releases', 88]].map(([name, value]) => ({ name, value }));
  const counters = [['Discovers/sec', 0.4], ['Offers/sec', 0.4], ['Requests/sec', 1.2], ['Acks/sec', 1.2], ['Nacks/sec', 0], ['Declines/sec', 0], ['Active Queue Length', 0], ['Milliseconds per packet (Avg)', 3.1]].map(([name, value]) => ({ name, value }));
  const items = [];
  const add = (ms, source, id, level, category, title, extra = {}) => items.push(Object.assign({ time: new Date(ms).toISOString(), source, id, level, category, title, details: '', ip: '', mac: '', host: '' }, extra));
  for (let i = 0; i < 150; i++) {
    const t = now - rnd() * 24 * H, l = leases[Math.floor(rnd() * 34)], r = rnd();
    const id = r < .55 ? 11 : r < .72 ? 10 : r < .8 ? 12 : r < .9 ? 32 : 17;
    const cat = { 11: 'Renew', 10: 'Lease', 12: 'Release', 32: 'DNS', 17: 'Cleanup' }[id];
    add(t, 'Audit log', id, 'Information', cat, AUDIT[id][0], { ip: l.ip, mac: l.mac.toUpperCase(), host: l.hostname });
  }
  add(now - 2 * H, 'Audit log', 14, 'Error', 'Capacity', 'Cannot lease: scope full', { ip: '192.168.50.0', details: 'Scope 192.168.50.0 has no free addresses.' });
  add(now - 2.1 * H, 'Audit log', 13, 'Warning', 'Conflict', 'Address in use (conflict)', { ip: '192.168.1.77', mac: 'DE6A2F11B3C4', details: '192.168.1.77 answered a conflict check. A device with a static IP is inside the scope.' });
  add(now - 5 * H, 'Audit log', 31, 'Error', 'DNS', 'DNS update failed', { ip: '192.168.1.63', host: 'PC-014.corp.example', details: 'DnsRegError 9005: DNS refused the update.' });
  add(now - 7 * H, 'Audit log', 15, 'Warning', 'Denied', 'Request denied', { mac: '3C22FB9A77E1', details: 'Denied by a MAC filter.' });
  add(now - 9 * H, 'DHCP Server', 1063, 'Warning', 'Capacity', 'Scope 192.168.50.0 is almost full', { details: 'The IP address range of scope 192.168.50.0 is 100 percent full.' });
  add(now - 11 * H, 'System', 1044, 'Information', 'Authorization', 'Server authorized in Active Directory', { details: 'The DHCP/BINL service has determined that it is authorized to start.' });
  add(now - 13 * H, 'DHCP Server', 20291, 'Information', 'Failover', 'Failover state changed to Normal', { details: 'Relationship DHCP1-DHCP2-LB: state Communication Interrupted to Normal.' });
  add(now - 3 * H, 'DHCP Client', 50036, 'Information', 'Client', 'DHCP Discover sent', { mac: '00155D010203', details: 'The DHCP client sent a Discover on adapter Ethernet.' });
  add(now - 3 * H + 800, 'DHCP Client', 50037, 'Information', 'Client', 'Offer received from 192.168.1.10', { mac: '00155D010203', ip: '192.168.1.57', details: 'The client received an offer from server 192.168.1.10.' });
  add(now - 4 * H, 'NPS', 6273, 'Warning', 'Network access', 'Access denied: a45e60c21190 on 192.168.1.2 port 7', { mac: 'A45E60C21190', details: 'Reason code 16: credentials mismatch (unknown MAC). The switch may place this device in a restricted network.' });
  add(now - 4.5 * H, 'NPS', 6272, 'Information', 'Network access', 'Access granted: host/pc-014.corp.example on 192.168.1.2 port 12', { mac: '00155D011400', details: 'Policy: domain computers (EAP-TLS).' });
  items.sort((a, b) => new Date(b.time) - new Date(a.time));
  const srcKey = s => ({ 'Audit log': 'audit', 'DHCP Server': 'server', 'DHCP Client': 'client', 'System': 'system', 'NPS': 'nps' }[s]);
  const offers = [
    { serverId: '192.168.1.10', offeredIp: '192.168.1.57', lease: '8d00h00m00s', mask: '255.255.255.0', router: '192.168.1.1', dns: '192.168.1.10', domain: 'corp.example', authorized: true },
    { serverId: '192.168.1.11', offeredIp: '192.168.1.58', lease: '8d00h00m00s', mask: '255.255.255.0', router: '192.168.1.1', dns: '192.168.1.10', domain: 'corp.example', authorized: true },
    { serverId: '192.168.1.250', offeredIp: '192.168.1.200', lease: '1d00h00m00s', mask: '255.255.255.0', router: '192.168.1.250', dns: '8.8.8.8', domain: '', authorized: false }
  ];
  return {
    ping: async () => ({ app: 'mydhcp', demo: true, version: '1.4.11', computer: 'Temp-PC', user: 'CORP\\you', isAdmin: true, servers: [], defaultServer: '' }),
    client: async () => ({ adapters: [adapter] }),
    servers: async () => ({ moduleAvailable: true, servers }),
    scanner: async () => ({ nmapInstalled: demoNmap, nmapPath: demoNmap ? 'C:\\Program Files (x86)\\Nmap\\nmap.exe' : '', wingetAvailable: true, isAdmin: true, adapters: [{ name: 'Ethernet', ip: '192.168.1.57' }, { name: 'Wi-Fi', ip: '10.0.0.23' }] }),
    discover: async (m) => {
      await new Promise(r => setTimeout(r, 900));
      if (m === 'nmap' && !demoNmap) return { available: false, method: 'nmap', offers: [], message: 'Nmap is not installed. Use the Install Nmap button, install it from nmap.org (with Npcap), or switch to the Built-in scanner.' };
      return { available: true, method: m === 'auto' && !demoNmap ? 'builtin' : m, message: '', offers };
    },
    capture: async since => { if (demoCap.running) demoStep(); return { running: demoCap.running, packets: demoCap.buf.filter(p => p.seq > since), last: demoCap.seq, errors: [], adapters: ['Ethernet'] }; },
    captureStart: async () => { demoCap.running = true; return { running: true, packets: demoCap.buf.slice(), last: demoCap.seq, errors: [], adapters: ['Ethernet'] }; },
    makers: async macs => ({ state: 'ok', makers: Object.fromEntries(String(macs).split(',').map(m => [m, m.startsWith('00155D') ? 'Microsoft Corporation' : 'Example Devices Inc.'])) }),
    names: async ips => ({ names: Object.fromEntries(String(ips).split(',').map(ip => [ip, 'device-' + ip.split('.').pop() + '.corp.example'])) }),
    captureStop: async () => { demoCap.running = false; return { running: false, packets: demoCap.buf.slice(), last: demoCap.seq, errors: [], adapters: ['Ethernet'] }; },
    installNmap: async () => { await new Promise(r => setTimeout(r, 1200)); demoNmap = true; return { ok: true, output: 'Demo mode. In the live app this runs: winget install --id Insecure.Nmap\n\nSuccessfully installed.', scanner: null }; },
    scopes: async () => ({ scopes }),
    leases: async (s, sc) => ({ leases: leases.filter(l => !sc || l.scopeId === sc) }),
    failover: async () => ({ relationships: failover }),
    stats: async () => ({ stats }),
    counters: async () => ({ counters }),
    activity: async (s, h, src) => {
      const keys = String(src).split(',');
      return { items: items.filter(i => keys.includes(srcKey(i.source)) && new Date(i.time).getTime() >= now - h * H), errors: [], sources: keys };
    },
    renew: async (alias, mode) => {
      await new Promise(r => setTimeout(r, 900));
      adapter.leaseObtained = new Date().toISOString(); adapter.leaseExpires = new Date(Date.now() + 8 * D).toISOString();
      return { ok: true, output: (mode === 'release-renew' ? 'Ethernet adapter Ethernet: IP address successfully released.\n\n' : '') + 'Windows IP Configuration\n\nEthernet adapter Ethernet: (sample output)\n   Lease renewed. Demo mode does not change your real network.', adapters: [adapter] };
    }
  };
}
let data = liveData;

/* ---------------------------------------------------------------- tooltip */
const tipEl = $('#tip');
function showTip(el) {
  const t = el.getAttribute('data-tip'); if (!t) return;
  tipEl.textContent = t; tipEl.hidden = false;
  const r = el.getBoundingClientRect(), w = tipEl.offsetWidth, h = tipEl.offsetHeight;
  let x = Math.min(Math.max(8, r.left), innerWidth - w - 8), y = r.bottom + 8;
  if (y + h > innerHeight - 8) y = Math.max(8, r.top - h - 8);
  tipEl.style.left = x + 'px'; tipEl.style.top = y + 'px';
}
const hideTip = () => { tipEl.hidden = true; };
document.addEventListener('mouseover', e => { const el = e.target.closest('[data-tip]'); if (el) showTip(el); else hideTip(); });
document.addEventListener('focusin', e => { const el = e.target.closest('[data-tip]'); if (el) showTip(el); });
document.addEventListener('focusout', hideTip);
document.addEventListener('scroll', hideTip, true);
document.addEventListener('keydown', e => { if (e.key === 'Escape') { hideTip(); closeDrawer(); } });

/* ---------------------------------------------------------------- ui helpers */
function table(id, cols, rows, opts = {}) {
  state.rows[id] = rows;
  if (!rows.length) return `<div class="empty">${esc(opts.empty || 'Nothing to show.')}</div>`;
  const head = cols.map(c => `<th ${c.tip ? tip(c.tip) : ''}>${esc(c.label)}</th>`).join('');
  const body = rows.map((r, i) => `<tr ${opts.click ? `class="click" data-action="${opts.click}" data-i="${i}" data-id="${id}"` : ''}>` +
    cols.map(c => `<td class="${c.cls || ''}">${c.html ? c.html(r) : esc(r[c.key])}</td>`).join('') + '</tr>').join('');
  return `<div class="tablewrap"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
}
const chip = (text, cls, tp) => `<span class="chip ${cls}" ${tp ? tip(tp) : ''}>${esc(text)}</span>`;
const meter = pct => `<div class="meter ${pct >= 90 ? 'err' : pct >= 80 ? 'warn' : ''}" role="img" aria-label="${Math.round(pct)} percent"><i style="width:${Math.min(100, Math.max(0, pct))}%"></i></div>`;
const card = (title, body, right = '', flush = false) => `<section class="card"><div class="card-head"><h2>${title}</h2><div>${right}</div></div><div class="card-body ${flush ? 'flush' : ''}">${body}</div></section>`;
const kpi = (label, value, sub, tp) => `<div class="card kpi" ${tip(tp)}><div class="label">${esc(label)}</div><div class="value">${value}</div><div class="sub">${sub}</div></div>`;
const errBox = (what, e) => `<div class="banner error"><b>${esc(what)}</b> ${esc(e && e.message || e)}</div>`;
function downloadCsv(name, cols, rows) {
  const q = v => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
  const text = [cols.map(c => q(c.label)).join(',')].concat(rows.map(r => cols.map(c => q(c.csv ? c.csv(r) : r[c.key])).join(','))).join('\r\n');
  try {
    const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type: 'text/csv' })); a.download = name; document.body.appendChild(a); a.click(); a.remove();
  } catch (e) { setBanner(`<div class="banner error">This browser blocked the download.</div>`); }
}
function setBanner(html) { $('#banner').innerHTML = html; }
function confirmDlg(title, body, okText) {
  return new Promise(res => {
    const d = $('#dlg'); $('#dlg-title').textContent = title; $('#dlg-body').textContent = body; $('#dlg-ok').textContent = okText || 'Continue';
    d.addEventListener('close', () => res(d.returnValue === 'ok'), { once: true }); d.showModal();
  });
}
function openDrawer(title, html) { $('#drawer-title').textContent = title; $('#drawer-body').innerHTML = html; $('#drawer').hidden = false; }
function closeDrawer() { $('#drawer').hidden = true; }

/* ---------------------------------------------------------------- pages */
const TITLES = { dashboard: 'Dashboard', lease: 'My lease', servers: 'Servers & offers', scopes: 'Scopes & leases', activity: 'Activity', capture: 'Live capture', failover: 'Failover & stats', help: 'Help' };
const settle = async obj => {
  const keys = Object.keys(obj), res = await Promise.allSettled(keys.map(k => obj[k]));
  const out = {}; keys.forEach((k, i) => { out[k] = res[i].status === 'fulfilled' ? res[i].value : { error: res[i].reason }; }); return out;
};
const srcList = () => Object.entries(state.act.src).filter(([, v]) => v).map(([k]) => k).join(',');


/* ---- observer mode: server status without any configured names */
try { state.knownSet = new Set(JSON.parse(localStorage.getItem('mydhcp-known') || '[]')); } catch (e) { state.knownSet = new Set(); }
function saveKnown() { try { localStorage.setItem('mydhcp-known', JSON.stringify(Array.from(state.knownSet))); } catch (e) { /* ignore */ } }
function srvStatus(id, auth) {
  if (auth === true) return ['Authorized', 'ok', 'Listed in Active Directory as an allowed DHCP server.'];
  if (state.knownSet.has(id)) return ['Known', 'ok', 'You marked this server as one of yours.'];
  if (auth === false) return ['Unrecognized', 'err', 'Not in the Active Directory authorized list and not marked as yours. Possible rogue DHCP server.'];
  return ['Not reviewed', 'warn', 'This app cannot tell whether this server is yours. If it is, press Mark as mine. Anything you do not mark stays highlighted.'];
}
const srvChip = (id, auth) => { const s = srvStatus(id, auth); return chip(s[0], s[1], s[2]); };
const markBtn = (id, auth) => auth === true ? '' : `<button class="btn ghost sm" data-action="toggle-known" data-sid="${esc(id)}" ${tip(state.knownSet.has(id) ? 'Remove this server from your list of known servers.' : 'Mark this server as one of yours. Saved in this browser only.')}>${state.knownSet.has(id) ? 'Unmark' : 'Mark as mine'}</button>`;
const srvCell = (id, auth) => `<span class="stat">${srvChip(id, auth)}${markBtn(id, auth)}</span>`;
const isBad = (id, auth) => auth === false && !state.knownSet.has(id);
function seenServers() {
  const m = new Map();
  buildServers(state.cap.packets).forEach(s => m.set(s.id, s.authorized));
  ((state.discover && state.discover.offers) || []).forEach(o => { if (o.serverId && (!m.has(o.serverId) || m.get(o.serverId) === null)) m.set(o.serverId, o.authorized); });
  return m;
}
function drawDashKpis() {
  const el = $('#dash-kpis'); if (!el || state.managed) return;
  const ad = state.dashAd, m = seenServers(), ids = Array.from(m.keys());
  const bad = ids.filter(i => isBad(i, m.get(i))).length, unrev = ids.filter(i => srvStatus(i, m.get(i))[0] === 'Not reviewed').length;
  const pk = state.cap.packets, naks = pk.filter(p => p.type === 'Nak' || p.type === 'Decline').length, convos = buildConvos(pk).length;
  el.innerHTML = '<div class="grid kpis">' +
    kpi('My lease' + (ad ? (ad.dhcpEnabled && ad.dhcpServer ? ' from ' + ad.dhcpServer : ' (static)') : ''), ad && ad.ip && ad.ip[0] ? esc(ad.ip[0]) : 'No lease', ad ? '' : 'No adapter found', 'The address this PC uses and which DHCP server gave it. Static means it was set by hand, not leased.') +
    kpi('DHCP servers seen', String(ids.length), unrev ? `${unrev} not reviewed` : 'all reviewed', 'Every DHCP server that has offered or acknowledged an address on this network segment, from live capture and scans.') +
    kpi('Unrecognized', String(bad), bad ? 'investigate now' : 'none', 'Servers that are not authorized in Active Directory and not marked as yours.') +
    kpi('Conversations', String(convos), state.cap.running ? 'capturing live' : 'capture not running', 'Client and server exchanges (Discover, Offer, Request, Ack) seen since the app started.') +
    kpi('Refusals', String(naks), 'Nak and Decline', 'Naks are requests a server refused. Declines are clients rejecting an address because of a conflict.') + '</div>';
}
async function pageDashboardObserver() {
  const cl = await data.client().catch(() => ({ adapters: [] }));
  state.dashAd = (cl.adapters || []).find(a => a.dhcpEnabled && a.dhcpServer) || (cl.adapters || [])[0] || null;
  return '<div id="dash-kpis"></div><div class="section" id="dash-offers"></div><div class="section" id="dash-live"></div>';
}
function offersBody(dis, compact) {
  if (state.scanning) return '<div class="empty">Scanning the network for DHCP offers... (a few seconds)</div>';
  if (!dis) return '<div class="empty">No scan yet. Press Scan now.</div>';
  if (dis.available === false) return `<div class="banner demo" style="margin:16px">${esc(dis.message || 'Scan not available.')} <a href="#" data-go="servers">Open scanner settings</a></div>`;
  return `<div style="padding:12px 16px">${chip('Scanned with ' + ({ builtin: 'Built-in scanner', nmap: 'Nmap' }[dis.method] || dis.method), 'info', 'The method that produced these results.')} ${dis.message ? `<span class="muted">${esc(dis.message)}</span>` : ''}</div>` + table('dash-offers-t', ((cols) => compact ? cols.filter(c => c.label !== 'Lease' && c.label !== 'DNS') : cols)([
    { label: 'Server (ID)', tip: TIPS.serverId, key: 'serverId', cls: 'mono' }, { label: 'Offered address', tip: TIPS.offered, key: 'offeredIp', cls: 'mono' },
    { label: 'Lease', tip: TIPS.lease, key: 'lease' }, { label: 'Router', tip: TIPS.router, key: 'router', cls: 'mono' }, { label: 'DNS', tip: TIPS.dns, key: 'dns', cls: 'mono' },
    { label: 'Status', tip: TIPS.auth, html: r => srvCell(r.serverId, r.authorized) }
  ]), dis.offers || [], { empty: 'No server answered. Either none is on this network segment, or replies were blocked.' });
}
function drawDashOffers() {
  const el = $('#dash-offers'); if (!el) return;
  el.innerHTML = card('Offers on this network (every DHCP server that answers)', offersBody(state.discover), `<button class="btn primary" data-action="dash-scan" ${state.scanning ? 'disabled' : ''} ${tip('Send a DHCP Discover now and list every server that offers an address. Your lease does not change.')}>Scan now</button>`, !!state.discover && state.discover.available !== false && !state.scanning);
}
function autoScan() {
  if (state.live === false && !state.discoverAuto) { /* demo also scans, using sample data */ }
  if (state.scanning || state.discover) return;
  state.scanning = true; drawDashOffers();
  data.discover(state.method, state.method === 'nmap' ? '' : state.scanAdapter)
    .then(r => { state.discover = r; }).catch(e => { state.discover = { available: false, message: e.message }; })
    .finally(() => { state.scanning = false; if (state.page === 'dashboard') { drawDashOffers(); drawDashKpis(); } });
}
function rescan() {
  // Refresh the offers box in place: the old table stays visible until the new result arrives.
  if (state.scanning || state.scanBusy) return;
  state.scanBusy = true;
  data.discover(state.method, state.method === 'nmap' ? '' : state.scanAdapter)
    .then(r => { state.discover = r; }).catch(() => { /* keep the previous result */ })
    .finally(() => { state.scanBusy = false; if (state.page === 'dashboard') { drawDashOffers(); drawDashKpis(); } });
}
async function pageDashboard() {
  if (!state.managed) return pageDashboardObserver();
  const d = await settle({ client: data.client(), servers: data.servers(), scopes: data.scopes(state.server), failover: data.failover(state.server), act: data.activity(state.server, state.hours, 'audit,server,client,system,nps') });
  const ad = d.client.adapters ? d.client.adapters.find(a => a.dhcpEnabled && a.dhcpServer) || d.client.adapters[0] : null;
  const srv = d.servers.servers || [], up = srv.filter(s => s.reachable).length;
  const scopes = d.scopes.scopes || [], top = scopes.slice().sort((a, b) => b.pct - a.pct)[0];
  const fo = (d.failover.relationships || [])[0];
  const items = d.act.items || [], issues = items.filter(i => i.level === 'Warning' || i.level === 'Error' || i.level === 'Critical');
  const errs = issues.filter(i => i.level !== 'Warning').length;
  let h = '<div class="grid kpis">';
  h += kpi('My lease', ad && ad.ip[0] ? esc(ad.ip[0]) : 'No lease', ad ? `from ${esc(ad.dhcpServer || 'static')} - expires ${esc(rel(ad.leaseExpires))}` : 'No adapter found', 'The address this PC received from DHCP, which server gave it, and when it must be renewed.');
  h += kpi('DHCP servers', srv.length ? `${up} of ${srv.length} up` : (d.servers.error ? 'Unknown' : 'None'), d.servers.moduleAvailable === false ? 'DHCP tools not installed' : 'authorized in Active Directory', 'Authorized DHCP servers and how many answer a ping.');
  h += kpi('Fullest scope', top ? `${Math.round(top.pct)}%` : 'n/a', top ? esc(top.name) : 'No scopes read', 'The scope with the highest percentage of addresses in use. Above 80% needs attention.');
  h += kpi('Failover', fo ? esc(fo.state) : 'Not set', fo ? esc(fo.mode) : 'no relationship', 'State of the failover relationship. Normal is healthy.');
  h += kpi('Problems', String(issues.length), `${errs} error${errs === 1 ? '' : 's'} in the last ${state.hours} h`, 'Warnings and errors seen in all DHCP logs during the selected period.');
  h += '</div>';

  // activity histogram
  const n = 24, span = state.hours * 36e5, start = Date.now() - span, buckets = Array.from({ length: n }, () => ({ t: 0, w: 0, e: 0 }));
  items.forEach(i => { const k = Math.min(n - 1, Math.max(0, Math.floor((new Date(i.time).getTime() - start) / span * n))); buckets[k].t++; if (i.level === 'Warning') buckets[k].w++; else if (i.level !== 'Information') buckets[k].e++; });
  const mx = Math.max(1, ...buckets.map(b => b.t));
  const bars = buckets.map((b, i) => {
    const s = new Date(start + span / n * i), e = new Date(start + span / n * (i + 1));
    return `<div class="bar ${b.e ? 'has-error' : b.w ? 'has-issue' : ''}" style="height:${Math.max(3, b.t / mx * 100)}%" ${tip(`${s.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })} to ${e.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}\n${b.t} events, ${b.w} warnings, ${b.e} errors`)}></div>`;
  }).join('');
  h += '<div class="section" id="dash-offers"></div>';
  h += '<div class="section" id="dash-live"></div>';
  h += '<div class="grid two section">';
  h += card('Activity over time', `<div class="bars">${bars}</div><div class="axis"><span>${esc(fmt(start))}</span><span>now</span></div><p class="note">Each bar is a slice of the selected period. Amber bars contain warnings, red bars contain errors. Hover a bar for the counts.</p>`);
  h += card('Scope usage', scopes.length ? scopes.map(s => `<div style="margin-bottom:12px" ${tip(`${s.name}: ${s.inUse} in use, ${s.free} free.`)}><div style="display:flex;justify-content:space-between"><span>${esc(s.name)}</span><span class="muted">${Math.round(s.pct)}%</span></div>${meter(s.pct)}</div>`).join('') : '<div class="empty">No scope data.</div>', '<button class="btn" data-go="scopes">Open scopes</button>');
  h += '</div>';
  h += `<div class="section">${card('Recent problems', table('dash-issues', [
    { label: 'Time', tip: TIPS.time, cls: 'nowrap', html: r => esc(fmt(r.time)) },
    { label: 'Source', tip: TIPS.source, key: 'source', cls: 'nowrap' },
    { label: 'Level', tip: TIPS.level, html: r => chip(r.level, levelClass(r.level), levelTip(r.level)) },
    { label: 'Summary', tip: TIPS.summary, cls: 'wrap', html: r => esc(r.title) },
    { label: 'ID', tip: TIPS.id, html: r => `<span class="mono" ${tip(explain(r))}>${esc(r.id)}</span>` }
  ], issues.slice(0, 8), { empty: 'No warnings or errors in this period.', click: 'open-event' }), '<button class="btn" data-go="activity">All activity</button>', true)}</div>`;
  const errors = [d.client, d.servers, d.scopes, d.failover, d.act].filter(x => x.error).map(x => x.error.message || x.error);
  if (errors.length) h += `<div class="section note">Some data could not be read: ${esc([...new Set(errors)].join(' | '))}</div>`;
  state.rows['dash-issues'] = issues.slice(0, 8);
  return h;
}

function leaseCard(a) {
  const T1 = a.leaseObtained && a.leaseExpires ? new Date((new Date(a.leaseObtained).getTime() + new Date(a.leaseExpires).getTime()) / 2).toISOString() : null;
  const T2 = a.leaseObtained && a.leaseExpires ? new Date(new Date(a.leaseObtained).getTime() + (new Date(a.leaseExpires) - new Date(a.leaseObtained)) * .875).toISOString() : null;
  const dis = a.dhcpEnabled ? '' : 'disabled';
  const kv = [['Adapter', a.alias, TIPS.adapter], ['Description', a.description, TIPS.adapter], ['MAC address', a.mac, TIPS.mac], ['DHCP enabled', a.dhcpEnabled ? 'Yes' : 'No (static address)', TIPS.dhcpEnabled],
    ['IP address', (a.ip || []).join(', '), TIPS.ip], ['Subnet mask', (a.mask || []).join(', '), TIPS.mask], ['Gateway', (a.gateway || []).join(', '), TIPS.gateway], ['DNS servers', (a.dns || []).join(', '), TIPS.dns],
    ['DHCP server', a.dhcpServer || '-', TIPS.dhcpServer], ['Lease obtained', fmt(a.leaseObtained), TIPS.obtained], ['Lease expires', `${fmt(a.leaseExpires)} (${rel(a.leaseExpires)})`, TIPS.expires]];
  const body = `<dl class="kv">${kv.map(([k, v, t]) => `<dt ${tip(t)}>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>` +
    (a.dhcpEnabled ? `<div class="section"><div class="label muted" style="font-size:12px;text-transform:uppercase;letter-spacing:.5px">Lease timeline</div><ol class="steps" style="margin-top:8px">
      <li><div><b>${esc(fmt(a.leaseObtained))}</b> Lease granted.</div></li>
      <li ${tip('T1: halfway through the lease the PC asks the SAME server to renew. This is the normal renewal you see as Lease renewed (ID 11).')}><div><b>${esc(fmt(T1))}</b> Renew attempt (50%).</div></li>
      <li ${tip('T2: if the first server did not answer, the PC asks ANY server (broadcast) at 87.5% of the lease. This is how the failover partner can take over.')}><div><b>${esc(fmt(T2))}</b> Rebind attempt (87.5%).</div></li>
      <li><div><b>${esc(fmt(a.leaseExpires))}</b> Lease ends. The PC must stop using the address.</div></li></ol></div>` : '<p class="note">This adapter uses a static address, so there is no lease to renew.</p>') +
    `<div class="row-actions section">
      <button class="btn primary" data-action="renew" data-alias="${esc(a.alias)}" ${dis} ${tip('Renew: ask the DHCP server to extend the lease you already have (ipconfig /renew). Your address normally stays the same and nothing is interrupted.')}>Renew lease</button>
      <button class="btn danger" data-action="release-renew" data-alias="${esc(a.alias)}" ${dis} ${tip('Release and renew: give the address back, then start from scratch with a new Discover (ipconfig /release then /renew). You lose the network for a few seconds and may get a different address. Use it to test what the servers offer.')}>Release and renew</button>
    </div>`;
  return card(`${esc(a.alias)} ${a.status ? chip(a.status, a.status === 'Up' ? 'ok' : 'neutral', 'Link status of the adapter.') : ''}`, body);
}
async function pageLease() {
  const r = await data.client();
  const ads = r.adapters || [];
  return (ads.length ? ads.map(leaseCard).join('<div class="section"></div>') : '<div class="empty">No network adapter with an IP address was found.</div>') +
    (state.renewOut ? `<div class="section">${card('Result of the last action', `<pre class="out">${esc(state.renewOut)}</pre>`)}</div>` : '');
}

async function pageServers() {
  const s = state.managed ? await data.servers() : { servers: [] };
  const mine = (await data.client().catch(() => ({ adapters: [] }))).adapters.map(a => a.dhcpServer);
  let h = !state.managed ? '' : card('Authorized DHCP servers', (s.moduleAvailable === false ? `<div class="banner demo" style="margin:0 0 12px">The DHCP management tools are not installed on this PC, so authorized servers cannot be read from Active Directory. Showing servers from the configuration file. Install RSAT DHCP tools to fix this.</div>` : '') +
    table('servers', [
      { label: 'Server', tip: 'DNS name of the DHCP server.', key: 'name' }, { label: 'IP address', tip: TIPS.ip, key: 'ip', cls: 'mono' },
      { label: 'Reachable', tip: TIPS.reach, html: r => chip(r.reachable ? 'Yes' : 'No', r.reachable ? 'ok' : 'err', TIPS.reach) },
      { label: 'Used by this PC', tip: 'Whether this PC\'s current lease came from this server.', html: r => mine.includes(r.ip) ? chip('Current lease', 'info', 'This PC got its address from this server.') : '' }
    ], s.servers || [], { empty: 'No servers found.' }), '', true);
  state.scanner = await data.scanner().catch(() => null);
  const sc = state.scanner, dis = state.discover;
  const nm = sc && sc.nmapInstalled;
  const METHODS = [
    ['builtin', 'Built-in scanner', 'Nothing to install. The app sends the DHCP Discover itself and listens for offers. Best first choice.'],
    ['auto', 'Automatic', 'Try the built-in scanner first. If it finds nothing or cannot start, use Nmap when it is installed.'],
    ['nmap', 'Nmap', 'Uses the free Nmap tool. It reads network packets at a lower level, so it works on PCs where the built-in scanner is blocked. Needs Nmap and Npcap installed.']
  ];
  const radios = METHODS.map(([v, t, d]) => `<label class="check" style="align-items:flex-start;margin-bottom:8px" ${tip(d)}><input type="radio" name="scan-method" value="${v}" ${state.method === v ? 'checked' : ''}><span><b>${t}</b><br><span class="muted">${esc(d)}</span></span></label>`).join('');
  const adSel = sc && sc.adapters && sc.adapters.length > 1 && state.method !== 'nmap'
    ? `<label class="muted" ${tip('Which network card sends the Discover. Leave on All to scan from every card that is up. Useful on PCs with VPN or several networks. A broadcast only reaches the network that card is connected to.')}>Network card <select id="scan-adapter"><option value="">All cards</option>${sc.adapters.map(a => `<option value="${esc(a.name)}" ${state.scanAdapter === a.name ? 'selected' : ''}>${esc(a.name)} (${esc(a.ip)})</option>`).join('')}</select></label>` : '';
  const nmapRow = sc ? `<div class="row-actions" style="margin-top:12px">${chip(nm ? 'Nmap installed' : 'Nmap not installed', nm ? 'ok' : 'neutral', nm ? 'Nmap was found at: ' + sc.nmapPath : 'Nmap was not found. You can still use the Built-in scanner.')}
      ${nm ? '' : `<button class="btn" data-action="install-nmap" ${tip('Download and install Nmap (with Npcap) using winget. This connects to the internet and needs Administrator rights. You will be asked to confirm.')}>Install Nmap</button>`}
      ${adSel}</div>` : '<p class="note">Scanner status is unavailable.</p>';
  const scanCard = card('Offer scanner', `<p class="note" style="margin-top:0">Choose how the app looks for DHCP servers. You can switch at any time; your choice is remembered in this browser.</p>${radios}${nmapRow}${state.installOut ? `<pre class="out">${esc(state.installOut)}</pre>` : ''}
    <details style="margin-top:12px"><summary class="muted" style="cursor:pointer">Which scanner should I use? (explanation)</summary>
      <div class="tablewrap" style="margin-top:8px"><table><thead><tr><th>&nbsp;</th><th>Built-in</th><th>Nmap</th></tr></thead><tbody>
        <tr><td>Install needed</td><td>No</td><td>Yes (Nmap and Npcap, about 40 MB)</td></tr>
        <tr><td>How it listens</td><td>A normal network socket on UDP port 68</td><td>Packet capture through Npcap</td></tr>
        <tr><td>Works if Windows DHCP Client holds port 68</td><td>May fail; the app tells you and suggests Nmap</td><td>Yes</td></tr>
        <tr><td>Extra tools</td><td>None</td><td>Many other Nmap scripts, not used by this app</td></tr>
        <tr><td>Maturity</td><td>New code written for this app</td><td>Widely used for many years</td></tr>
        <tr><td>Reaches other VLANs</td><td colspan="2">No. Both send a broadcast, which stays on the PC's own VLAN. Run from a PC on each VLAN you want to check.</td></tr>
        <tr><td>Changes anything</td><td colspan="2">No. It only asks for offers; it does not accept one, so your lease is not changed.</td></tr>
      </tbody></table></div></details>`);
  const methodName = { builtin: 'Built-in scanner', nmap: 'Nmap' };
  const dBody = !dis ? `<p class="note">Press <b>Discover offers</b> to send a DHCP Discover on this network and list every server that answers. It does not change your lease. Run it only on networks you manage.</p>` :
    dis.available === false ? `<div class="banner demo" style="margin:0">${esc(dis.message || 'Discovery is not available.')}</div>` :
    `<div style="padding:12px 16px">${chip('Scanned with ' + (methodName[dis.method] || dis.method), 'info', 'The method that produced these results.')} ${dis.message ? `<span class="muted">${esc(dis.message)}</span>` : ''}</div>` + table('offers', [
      { label: 'Server (ID)', tip: TIPS.serverId, key: 'serverId', cls: 'mono' }, { label: 'Offered address', tip: TIPS.offered, key: 'offeredIp', cls: 'mono' },
      { label: 'Lease', tip: TIPS.lease, key: 'lease' }, { label: 'Router', tip: TIPS.router, key: 'router', cls: 'mono' }, { label: 'DNS', tip: TIPS.dns, key: 'dns', cls: 'mono' },
      { label: 'Status', tip: TIPS.auth, html: r => srvCell(r.serverId, r.authorized) }
    ], dis.offers || [], { empty: 'No server answered the Discover.' });
  h += '<div class="section"></div>' + scanCard;
  h += '<div class="section"></div>' + card('Offers on this network', dBody, '<button class="btn primary" data-action="discover" ' + tip('Send a DHCP Discover with the scanner chosen above and collect every Offer. Your lease does not change.') + '>Discover offers</button>', !!dis && dis.available !== false);
  h += '<div class="section"></div>' + card('How an offer is made', `<ol class="steps">
    <li ${tip('Discover: a client with no address shouts to everyone: is there a DHCP server?')}><div><b>Discover</b> The client broadcasts a request.</div></li>
    <li ${tip('Offer: every DHCP server that hears it proposes an address, lease time, router and DNS. With failover or a rogue server you may see more than one.')}><div><b>Offer</b> Each server proposes an address.</div></li>
    <li ${tip('Request: the client picks one offer (usually the first) and asks for it by naming the server.')}><div><b>Request</b> The client chooses one offer.</div></li>
    <li ${tip('Acknowledge: the chosen server confirms and the lease starts. This is audit log ID 10 (new) or 11 (renew).')}><div><b>Acknowledge</b> The server confirms the lease.</div></li></ol>`);
  return h;
}

async function pageScopes() {
  const sc = await data.scopes(state.server);
  const scopes = sc.scopes || [];
  if (state.scope && !scopes.some(s => s.scopeId === state.scope)) state.scope = '';
  let h = card('Scopes', table('scopes', [
    { label: 'Name', tip: TIPS.scope, key: 'name' }, { label: 'Scope ID', tip: TIPS.scope, key: 'scopeId', cls: 'mono' },
    { label: 'State', tip: TIPS.state, html: r => chip(r.state, r.state === 'Active' ? 'ok' : 'neutral', TIPS.state) },
    { label: 'Range', tip: TIPS.range, cls: 'mono nowrap', html: r => `${esc(r.start)} - ${esc(r.end)}` },
    { label: 'Lease (hours)', tip: TIPS.lease, key: 'leaseHours' },
    { label: 'In use', tip: TIPS.inuse, key: 'inUse' }, { label: 'Free', tip: TIPS.free, key: 'free' },
    { label: 'Usage', tip: TIPS.usage, html: r => `<div style="display:flex;gap:8px;align-items:center">${meter(r.pct)}<span>${Math.round(r.pct)}%</span></div>` }
  ], scopes, { click: 'select-scope', empty: 'No scopes were returned.' }), '<span class="muted">Click a scope to filter the leases below</span>', true);
  h += '<div class="section"></div><div id="lease-area"></div>';
  return h;
}
async function loadLeases() {
  const area = $('#lease-area'); if (!area) return;
  const r = await data.leases(state.server, state.scope);
  loadMakers((r.leases || []).map(l => l.mac));
  let rows = r.leases || [];
  const q = state.leaseQ.toLowerCase();
  if (q) rows = rows.filter(l => [l.ip, l.mac, l.hostname, l.scopeId].join(' ').toLowerCase().includes(q));
  if (state.leaseState) rows = rows.filter(l => l.type === state.leaseState);
  const cols = [
    { label: 'IP address', tip: TIPS.ip, key: 'ip', cls: 'mono' }, { label: 'Host name', tip: TIPS.host, key: 'hostname' }, { label: 'MAC address', tip: TIPS.mac + ' Under it: who made the network card.', html: l => `<span class="mono">${esc(l.mac)}</span>` + makerLine(l.mac), csv: l => l.mac },
    { label: 'Scope', tip: TIPS.scope, key: 'scopeId', cls: 'mono' },
    { label: 'Type', tip: TIPS.type, html: l => chip(l.type, l.type === 'Reservation' ? 'info' : 'neutral', TIPS.type), csv: l => l.type },
    { label: 'State', tip: 'Active: in use now. Expired: lease ran out. Declined: a client refused it (conflict).', html: l => chip(l.state, /Active/.test(l.state) ? 'ok' : 'warn', 'State of the lease in the DHCP database.'), csv: l => l.state },
    { label: 'Expires', tip: TIPS.expires, cls: 'nowrap', html: l => `${esc(fmt(l.expires))} <span class="muted">(${esc(rel(l.expires))})</span>`, csv: l => l.expires }
  ];
  state.leaseCols = cols; state.leaseRows = rows;
  area.innerHTML = card(`Leases ${state.scope ? '(' + esc(state.scope) + ')' : '(all scopes)'} <span class="muted">${rows.length}</span>`,
    `<div class="filters" style="margin:-16px -16px 0;"><input type="search" id="lease-q" placeholder="Search IP, name or MAC" value="${esc(state.leaseQ)}" ${tip('Type part of an IP address, host name or MAC address.')}>
      <select id="lease-type" ${tip('Show only normal leases or only reservations.')}><option value="">All types</option><option ${state.leaseState === 'DHCP' ? 'selected' : ''}>DHCP</option><option ${state.leaseState === 'Reservation' ? 'selected' : ''}>Reservation</option></select>
      <button class="btn" data-action="export-leases" ${tip('Save the leases shown here as a CSV file.')}>Export CSV</button>${state.scope ? '<button class="btn ghost" data-action="clear-scope">Show all scopes</button>' : ''}</div>` +
    table('leases', cols, rows, { empty: 'No leases match.' }), '', true);
}

function filteredActivity() {
  const f = state.act, q = f.q.toLowerCase();
  return (state.actItems || []).filter(i => (!f.cat || i.category === f.cat) && (!f.level || i.level === f.level) &&
    (!q || [i.title, i.details, i.ip, i.mac, i.host, i.id, i.source].join(' ').toLowerCase().includes(q)));
}
const ACT_COLS = [
  { label: 'Time', tip: TIPS.time, cls: 'nowrap', html: r => esc(fmt(r.time)), csv: r => r.time },
  { label: 'Source', tip: TIPS.source, key: 'source', cls: 'nowrap' },
  { label: 'Level', tip: TIPS.level, html: r => chip(r.level, levelClass(r.level), levelTip(r.level)), csv: r => r.level },
  { label: 'Category', tip: TIPS.category, html: r => chip(r.category, 'neutral', CATTIP[r.category] || ''), csv: r => r.category },
  { label: 'ID', tip: TIPS.id, html: r => `<span class="mono" ${tip(explain(r))}>${esc(r.id)}</span>`, csv: r => r.id },
  { label: 'Summary', tip: TIPS.summary, cls: 'wrap', html: r => esc(r.title), csv: r => r.title },
  { label: 'IP', tip: TIPS.ip, key: 'ip', cls: 'mono nowrap' }, { label: 'MAC', tip: TIPS.mac, key: 'mac', cls: 'mono nowrap' }, { label: 'Host', tip: TIPS.host, key: 'host' }
];
async function pageActivity() {
  const r = await data.activity(state.server, state.hours, srcList());
  state.actItems = r.items || []; state.actErrors = r.errors || [];
  const S = state.act.src, cats = [...new Set(state.actItems.map(i => i.category))].sort();
  const sc = (k, label, tp) => `<label class="check" ${tip(tp)}><input type="checkbox" data-src="${k}" ${S[k] ? 'checked' : ''}><span>${label}</span></label>`;
  const srcErr = state.actErrors.length ? `<div class="banner error"><b>Some sources could not be read.</b><br>${state.actErrors.map(esc).join('<br>')}</div>` : '';
  const hint = !state.actItems.length ? `<div class="banner demo"><b>No activity found.</b> Common reasons: the selected server (${esc(state.server)}) is not reachable from this PC or is not a DHCP server; this PC uses a static address so it has no DHCP client events; the period is too short; or you lack rights to read the server's audit log share. Check the messages above, or try a longer period.</div>` : '';
  return srcErr + hint + card('All DHCP activity', `<div class="filters" style="margin:-16px -16px 0;">
      ${sc('audit', 'Audit log', 'The DHCP server audit log: every lease, renew, release, conflict and DNS update.')}
      ${sc('server', 'DHCP Server events', 'Windows event log of the DHCP Server service.')}
      ${sc('client', 'DHCP Client events', 'Events from this PC\'s DHCP Client service.')}
      ${sc('system', 'System', 'Service start/stop and Active Directory authorization events.')}
      ${sc('nps', 'NPS', 'Network Policy Server accept and reject decisions (needs npsServer in the configuration).')}
      <select id="act-level" ${tip('Filter by severity.')}><option value="">All levels</option>${['Information', 'Warning', 'Error'].map(l => `<option ${state.act.level === l ? 'selected' : ''}>${l}</option>`).join('')}</select>
      <select id="act-cat" ${tip('Filter by kind of activity.')}><option value="">All categories</option>${cats.map(c => `<option ${state.act.cat === c ? 'selected' : ''}>${esc(c)}</option>`).join('')}</select>
      <input type="search" id="act-q" placeholder="Search text, IP, MAC, host" value="${esc(state.act.q)}" ${tip('Type part of an IP address, MAC address, host name or message.')}>
      <button class="btn" data-action="export-activity" ${tip('Save the rows shown as a CSV file for a report or ticket.')}>Export CSV</button></div>
      <div id="act-table"></div>`, `<span class="muted" id="act-count"></span>`, true);
}
function drawActivity() {
  const rows = filteredActivity(), shown = rows.slice(0, 300);
  $('#act-table').innerHTML = table('activity', ACT_COLS, shown, { click: 'open-event', empty: 'No activity matches the filters and period.' });
  $('#act-count').textContent = rows.length > shown.length ? `Showing ${shown.length} of ${rows.length}` : `${rows.length} records`;
  state.actShown = shown;
}

async function pageFailover() {
  const d = await settle({ f: data.failover(state.server), s: data.stats(state.server), c: data.counters(state.server) });
  const rels = d.f.relationships || [];
  let h = card('Failover relationships', table('fo', [
    { label: 'Name', tip: TIPS.relationship, key: 'name' }, { label: 'Servers', tip: TIPS.relationship, html: r => `${esc(r.primary)} + ${esc(r.secondary)}` },
    { label: 'Mode', tip: TIPS.mode, html: r => esc(r.mode) + (r.mode === 'LoadBalance' ? ` (${esc(r.lbPercent)}%)` : '') },
    { label: 'State', tip: TIPS.fstate, html: r => chip(r.state, r.state === 'Normal' ? 'ok' : 'err', TIPS.fstate) },
    { label: 'MCLT', tip: TIPS.mclt, key: 'mclt' }, { label: 'Authentication', tip: 'Whether messages between the servers are signed with a shared secret.', html: r => chip(r.auth ? 'On' : 'Off', r.auth ? 'ok' : 'warn', 'Message authentication between the two servers.') },
    { label: 'Scopes', tip: TIPS.scope, cls: 'mono', html: r => esc((r.scopes || []).join(', ')) }
  ], rels, { empty: d.f.error ? 'Could not read failover: ' + (d.f.error.message || d.f.error) : 'No failover relationship is configured on this server.' }), '', true);
  const stats = (d.s.stats || []).map(x => ({ name: x.name, value: /Time$/.test(x.name) ? fmt(x.value) : x.value }));
  const ctr = d.c.counters || [];
  h += '<div class="grid two section">' +
    card('Server statistics', table('stats', [{ label: 'Statistic', tip: 'Totals kept by the DHCP service since it started.', key: 'name' }, { label: 'Value', tip: 'Current value.', key: 'value' }], stats, { empty: d.s.error ? 'Could not read statistics: ' + (d.s.error.message || d.s.error) : 'No statistics.' }), '', true) +
    card('Live counters', table('ctr', [{ label: 'Counter', tip: TIPS.counter, key: 'name' }, { label: 'Value', tip: 'Value at the moment of the last refresh.', key: 'value' }], ctr, { empty: d.c.error ? 'Could not read counters: ' + (d.c.error.message || d.c.error) : 'No counters.' }), '', true) + '</div>';
  return h;
}

function pageHelp() {
  const idRows = Object.entries(AUDIT).map(([id, v]) => ({ id, name: v[0], text: v[1] }));
  const terms = [['Lease', 'A loan of an IP address for a set time.'], ['Scope', 'A range of addresses one DHCP server hands out for one network.'], ['Reservation', 'A fixed address always given to one MAC address.'],
    ['Exclusion', 'Addresses inside a scope that are never handed out.'], ['Options', 'Extra settings sent with a lease: router (3), DNS servers (6), domain name (15).'], ['Authorized server', 'A DHCP server permitted in Active Directory.'],
    ['Rogue server', 'A DHCP server nobody authorized, such as a router or an attacker\'s device.'], ['Failover', 'Two servers share one scope so either can answer.'], ['T1 / T2', 'Renew at 50% and rebind at 87.5% of the lease.'], ['APIPA', 'An address starting 169.254 that a PC gives itself when no DHCP server answered.']];
  return card('How DHCP works', `<ol class="steps"><li><div><b>Discover.</b> A PC with no address broadcasts.</div></li><li><div><b>Offer.</b> Servers propose an address.</div></li><li><div><b>Request.</b> The PC picks one offer.</div></li><li><div><b>Acknowledge.</b> The server confirms. The lease begins.</div></li></ol><p class="note">Halfway through the lease the PC renews. If the lease ends and no server answers, Windows falls back to a 169.254.x.x address.</p>`) +
    '<div class="section"></div>' + card('Glossary', table('gloss', [{ label: 'Term', tip: 'A word used in this app.', key: 'a' }, { label: 'Meaning', tip: 'Plain-language meaning.', key: 'b' }], terms.map(([a, b]) => ({ a, b })), {}), '', true) +
    '<div class="section"></div>' + card('Audit log event IDs', table('ids', [{ label: 'ID', tip: 'Number at the start of each audit log line.', key: 'id', cls: 'mono' }, { label: 'Name', tip: 'Short name.', key: 'name' }, { label: 'What it means', tip: 'Explanation.', key: 'text', cls: 'wrap' }], idRows, {}), '', true) +
    '<div class="section"></div>' + card('Tips', `<ul><li>Hover over any heading, button, status or ID for an explanation.</li><li>Use <b>Activity</b> to see everything in one place. Filter by MAC or IP to follow one device.</li><li>A <b>Warning</b> for ID 13 or 15, or an <b>Error</b> for ID 14 or 31, needs action: hover the ID for what it means.</li><li>An <b>Unrecognized</b> server in Offers should be investigated at once.</li></ul>`);
}

/* ---------------------------------------------------------------- navigation and rendering */

const PKT = {
  Discover: ['neutral', 'A device with no address asks everyone on the network: is there a DHCP server? Sent as a broadcast by the client.'],
  Offer: ['info', 'A DHCP server proposes an address, lease time, router and DNS to a client. Every server that hears a Discover can answer, so a rogue server shows up here.'],
  Request: ['neutral', 'The client asks for an address. The Server ID inside says which server it chose, or it is a renewal of an existing lease.'],
  Ack: ['ok', 'The server confirms the lease. The client may now use the address.'],
  Nak: ['err', 'The server refuses the request, for example the address is wrong for this network. The client must start again with a Discover.'],
  Decline: ['warn', 'The client found that the offered address is already in use (an address conflict) and refuses it.'],
  Release: ['neutral', 'The client gives its address back to the server.'],
  Inform: ['neutral', 'A client with a manually set address asks the server only for settings such as DNS.']
};

function buildConvos(packets) {
  const m = new Map();
  packets.forEach(p => {
    const key = p.xid + '|' + p.mac;
    let c = m.get(key);
    if (!c) { c = { xid: p.xid, mac: p.mac, host: '', start: p.time, last: p.time, steps: [], servers: new Set(), ip: '', rogue: false }; m.set(key, c); }
    c.last = p.time; if (p.hostname) c.host = p.hostname; c.steps.push(p);
    const sv = p.from === 'server' ? (p.serverId || p.src) : p.serverId; if (sv) c.servers.add(sv);
    if (p.yourIp) c.ip = p.yourIp; else if (p.requestedIp && !c.ip) c.ip = p.requestedIp; else if (p.clientIp && !c.ip) c.ip = p.clientIp;
    if (p.authorized === false) c.rogue = true;
  });
  const out = Array.from(m.values());
  out.forEach(c => {
    const t = new Set(c.steps.map(x => x.type));
    c.servers = Array.from(c.servers);
    c.result = t.has('Nak') ? 'Refused (Nak)' : t.has('Decline') ? 'Declined (address conflict)' : t.has('Release') ? 'Released' : t.has('Ack') ? 'Lease granted' : t.has('Request') ? 'Request seen' : t.has('Offer') ? 'Offered, not taken yet' : t.has('Discover') ? 'Looking for a server' : 'Seen';
  });
  return out.sort((a, b) => new Date(b.last) - new Date(a.last));
}
function buildServers(packets) {
  const m = new Map();
  packets.forEach(p => {
    if (p.from !== 'server') return;
    const id = p.serverId || p.src;
    let s = m.get(id); if (!s) { s = { id, authorized: null, counts: {}, clients: new Set(), last: p.time, router: '', dns: '' }; m.set(id, s); }
    s.counts[p.type] = (s.counts[p.type] || 0) + 1; s.clients.add(p.mac); s.last = p.time;
    if (p.authorized !== null && p.authorized !== undefined) s.authorized = p.authorized;
    if (p.router) s.router = p.router; if (p.dns) s.dns = p.dns;
  });
  return Array.from(m.values()).sort((a, b) => new Date(b.last) - new Date(a.last));
}
function flowHtml(c) {
  // Collapse repeats (a client often re-sends Discover several times) into "Discover x4".
  const groups = [];
  c.steps.forEach(p => {
    const g = groups[groups.length - 1];
    if (g && g.type === p.type && g.src === p.src) { g.n++; g.last = p; } else groups.push({ type: p.type, src: p.src, dst: p.dst, n: 1, last: p });
  });
  const shown = groups.slice(0, 8);
  return '<span class="flow">' + shown.map((g, i) =>
    (i ? '<span class="arrow">&rsaquo;</span>' : '') +
    `<span ${tip(`${g.type}${g.n > 1 ? ' (sent ' + g.n + ' times)' : ''}: ${g.src} to ${g.dst}\n${(PKT[g.type] || [0, ''])[1]}`)}>${chip(g.type + (g.n > 1 ? ' x' + g.n : ''), (PKT[g.type] || ['neutral'])[0])}</span>`).join('') +
    (groups.length > 8 ? '<span class="muted">...</span>' : '') + '</span>';
}
function liveHtml(limit, showAllLink, part = 'all', compact = false) {
  const resultHtml = x => (x.rogue ? chip('Rogue server', 'err', 'A server that is not authorized took part.') + ' ' : '') + chip(x.result, x.result === 'Lease granted' ? 'ok' : /Refused|Declined/.test(x.result) ? 'err' : 'neutral', 'Outcome so far.');
  const keep = (cols, drop) => compact ? cols.filter(c => !drop.includes(c.label)) : cols;
  const c = state.cap, probs = (c.errors || []).concat(c.err ? [c.err.message || String(c.err)] : []);
  let h = '';
  if (!c.running) h += `<div class="banner demo" style="margin:0 0 12px"><b>Live capture is not running.</b> ${probs.length ? esc([...new Set(probs)].join(' | ')) : 'It starts automatically when My DHCP runs as Administrator.'}</div>`;
  const servers = buildServers(c.packets), convos = buildConvos(c.packets);
  learnClients(c.packets); loadMakers(convos.slice(0, limit).map(x => x.mac));
  const rogues = servers.filter(s => isBad(s.id, s.authorized)), unrev = servers.filter(s => srvStatus(s.id, s.authorized)[0] === 'Not reviewed');
  const authMap = new Map(servers.map(s => [s.id, s.authorized]));
  convos.forEach(c => { c.rogue = c.servers.some(id => isBad(id, authMap.get(id))); });
  if (rogues.length) h += `<div class="banner error" style="margin:0 0 12px"><b>Unrecognized DHCP server on the network:</b> <span class="mono">${esc(rogues.map(s => s.id).join(', '))}</span>. Find its switch port and remove it.</div>`;
  if (!rogues.length && unrev.length) h += `<div class="banner demo" style="margin:0 0 12px"><b>${unrev.length} DHCP server${unrev.length === 1 ? '' : 's'} not reviewed.</b> If a server below is one of yours, press <b>Mark as mine</b>. Servers you do not mark stay highlighted so an unexpected one stands out. Nothing needs to be typed in.</div>`;
  state.rows['live-servers'] = servers; state.rows['live-convos'] = convos.slice(0, limit);
  const serversCard = card(`DHCP servers seen on the network ${chip(c.running ? 'live' : 'stopped', c.running ? 'ok' : 'neutral', 'Updates every 1.5 seconds while this page is open.')}`, table('live-servers', keep([
    { label: 'Server', tip: TIPS.serverId, key: 'id', cls: 'mono' },
    { label: 'Status', tip: TIPS.auth, html: s => srvCell(s.id, s.authorized) },
    { label: 'Offers', tip: 'Offers this server sent.', html: s => esc(s.counts.Offer || 0) }, { label: 'Acks', tip: 'Leases this server confirmed.', html: s => esc(s.counts.Ack || 0) },
    { label: 'Naks', tip: 'Requests this server refused.', html: s => esc(s.counts.Nak || 0) }, { label: 'Clients', tip: 'Different devices this server talked to.', html: s => esc(s.clients.size) },
    { label: 'Router offered', tip: TIPS.router, key: 'router', cls: 'mono' }, { label: 'DNS offered', tip: TIPS.dns, key: 'dns', cls: 'mono' },
    { label: 'Last seen', tip: TIPS.time, cls: 'nowrap', html: s => esc(hm(s.last)) }
  ], ['Router offered', 'DNS offered', 'Naks', 'Last seen']), servers, { empty: c.running ? 'No server has answered yet. Waiting for DHCP traffic...' : 'No data.' }), '', true);
  const convosCard = card('Who is talking to whom', table('live-convos', keep([
    { label: 'Last activity', tip: TIPS.time, cls: 'nowrap', html: x => esc(hm(x.last)) },
    { label: 'Client', tip: 'The device asking for an address: its name and kind when it says them, its MAC address, and who made its network card.', html: x => nameLines(x.mac, x.host) + `<span class="mono">${esc(x.mac)}</span>` + makerLine(x.mac) },
    { label: 'Server(s)', tip: 'The DHCP server or servers that answered or were chosen. More than one server in one conversation means several offers.', cls: 'mono', html: x => x.servers.map(s => esc(s)).join('<br>') || '<span class="muted">none yet</span>' },
    { label: 'Address', tip: 'The address offered, requested or leased.', key: 'ip', cls: 'mono' },
    { label: 'What happened', tip: 'The messages of this conversation in order. Hover a chip for details.', cls: 'wrap', html: x => flowHtml(x) + (compact ? '<div style="margin-top:4px">' + resultHtml(x) + '</div>' : '') },
    { label: 'Result', tip: 'Outcome so far.', html: x => resultHtml(x) }
  ], ['Address', 'Result']), convos.slice(0, limit), { click: 'open-convo', empty: c.running ? 'No DHCP conversations yet. They appear as devices request or renew addresses.' : 'No data.' }),
  `${who.note ? `<span class="muted">${esc(who.note)}</span> ` : ''}<button class="btn" data-action="find-names" ${who.busy ? 'disabled' : ''} ${tip('Ask the network for the names of clients that sent none (the router\'s DNS, or the device itself). This sends a few lookups; nothing goes to the internet unless your DNS server forwards them.')}>Find names</button> ` +
  (showAllLink ? '<button class="btn" data-go="capture">Open Live capture</button>' : `<span class="muted">${convos.length} ${convos.length === 1 ? 'conversation' : 'conversations'}</span>`), true);
  if (part === 'servers') return h + serversCard;
  if (part === 'convos') return convosCard;
  return h + serversCard + '<div class="section"></div>' + convosCard;
}
function drawLive(id, limit, link, part, compact) { const el = $('#' + id); if (el) el.innerHTML = liveHtml(limit, link, part || 'all', !!compact); }
function drawDashLive() {
  if ($('#dash-live')) drawLive('dash-live', 8, true);
  else { drawLive('dash-servers', 8, true, 'servers', true); drawLive('dash-convos', 40, true, 'convos', true); }
}
async function ensureCapture() {
  if (state.cap.running || state.capTried) return;
  state.capTried = true;
  try { const c = await data.captureStart(''); state.cap = { packets: c.packets || [], last: c.last || 0, running: !!c.running, errors: c.errors || [] }; }
  catch (e) { state.cap.err = e; }
}
function filteredCap() {
  const f = state.capf, q = f.q.toLowerCase();
  return state.cap.packets.filter(p => (!f.type || p.type === f.type) && (!f.rogue || p.authorized === false) &&
    (!q || [p.src, p.dst, p.mac, p.hostname, p.xid, p.yourIp, p.requestedIp, p.serverId, p.clientIp].join(' ').toLowerCase().includes(q)));
}
const CAP_COLS = [
  { label: 'Time', tip: TIPS.time, cls: 'nowrap', html: r => esc(new Date(r.time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })), csv: r => r.time },
  { label: 'Type', tip: 'The DHCP message type. Hover a type chip for an explanation.', html: r => chip(r.type, (PKT[r.type] || ['neutral'])[0], (PKT[r.type] || [0, 'DHCP message'])[1]), csv: r => r.type },
  { label: 'From', tip: 'Server: sent by a DHCP server (replies). Client: sent by a device asking for something.', html: r => `${chip(r.from, r.from === 'server' ? 'info' : 'neutral', r.from === 'server' ? 'Sent by a DHCP server.' : 'Sent by a client device.')} <span class="mono">${esc(r.src)}</span>`, csv: r => r.src },
  { label: 'To', tip: 'Destination address. 255.255.255.255 is a broadcast heard by everyone on the segment.', key: 'dst', cls: 'mono nowrap' },
  { label: 'Client MAC', tip: TIPS.mac + ' Under it: who made the network card.', cls: 'nowrap', html: r => `<span class="mono">${esc(r.mac)}</span>` + makerLine(r.mac), csv: r => r.mac },
  { label: 'Host', tip: TIPS.host + ' Under it: the kind of device, when it says.', html: r => nameLines(r.mac, r.hostname), csv: r => r.hostname || clientFacts(r.mac, '').found },
  { label: 'Address', tip: 'Offer and Ack: the address given (Your IP). Request: the address asked for. Otherwise the address the client already has.', cls: 'mono nowrap', html: r => esc(r.yourIp || r.requestedIp || r.clientIp || ''), csv: r => r.yourIp || r.requestedIp || r.clientIp },
  { label: 'Server ID', tip: TIPS.serverId, key: 'serverId', cls: 'mono nowrap' },
  { label: 'Status', tip: TIPS.auth, html: r => r.from === 'server' ? srvChip(r.serverId || r.src, r.authorized) : '', csv: r => r.from === 'server' ? srvStatus(r.serverId || r.src, r.authorized)[0] : '' },
  { label: 'Transaction', tip: 'Transaction ID (xid). All messages of one conversation share it, so you can follow Discover, Offer, Request and Ack together.', key: 'xid', cls: 'mono' }
];
async function pageCapture() {
  state.scanner = await data.scanner().catch(() => null);
  const ads = (state.scanner && state.scanner.adapters) || [];
  const c = await data.capture(0).catch(e => ({ error: e, running: false, packets: [], last: 0, errors: [] }));
  state.cap = { packets: c.packets || [], last: c.last || 0, running: !!c.running, errors: c.errors || [], err: c.error };
  const types = Object.keys(PKT);
  return '<div id="cap-live"></div><div class="section"></div>' + card('All DHCP packets (raw view)', `
    <p class="note" style="margin-top:0">Shows every DHCP packet this PC can see, from every server and client, authorized or not. Needs Administrator rights. It only listens; it sends nothing.</p>
    <div class="row-actions">
      <button class="btn primary" id="cap-start" data-action="cap-start" ${tip('Start listening for DHCP packets on the selected network card.')}>Start capture</button>
      <button class="btn danger" id="cap-stop" data-action="cap-stop" ${tip('Stop listening.')}>Stop</button>
      <button class="btn" data-action="cap-clear" ${tip('Clear the table on screen. The capture keeps running.')}>Clear screen</button>
      ${ads.length > 1 ? `<label class="muted" ${tip('Which network card to listen on. All cards listens on every card that is up.')}>Network card <select id="cap-adapter"><option value="">All cards</option>${ads.map(a => `<option value="${esc(a.name)}">${esc(a.name)} (${esc(a.ip)})</option>`).join('')}</select></label>` : ''}
      <span id="cap-status"></span></div>
    <div id="cap-err"></div>
    <details style="margin-top:12px"><summary class="muted" style="cursor:pointer">What can this see, and what not? (explanation)</summary>
      <ul class="note"><li>Broadcasts are heard by every device on the same VLAN, so Discover messages and most Offers are visible from any PC on that VLAN.</li>
      <li>On a switched network, messages sent directly to one device (many Offers and Acks, and renewals sent straight to a server) are not delivered to this PC, so they are not visible here.</li>
      <li>To see everything, run this on the DHCP server or router itself, or connect this PC to a mirror (SPAN) port of the switch that copies all traffic to it.</li>
      <li>You only see the VLAN this PC is on. To watch another VLAN, run it from a PC on that VLAN.</li>
      <li>Windows clients often ask servers to reply by broadcast, so many Offers can still be seen.</li></ul></details>
    <div class="filters" style="margin:12px -16px 0">
      <select id="cap-type" ${tip('Show only one message type.')}><option value="">All types</option>${types.map(t => `<option>${t}</option>`).join('')}</select>
      <input type="search" id="cap-q" placeholder="Search MAC, IP, host, transaction" ${tip('Type part of a MAC address, IP address, host name or transaction ID.')}>
      <label class="check" ${tip('Show only messages from servers that are not in the authorized list.')}><input type="checkbox" id="cap-rogue"><span>Unrecognized servers only</span></label>
      <button class="btn" data-action="export-cap" ${tip('Save the rows shown as a CSV file.')}>Export CSV</button></div>
    <div id="cap-summary" style="padding:12px 0"></div><div id="cap-table" style="margin:0 -16px -16px"></div>`);
}
function drawCap() {
  const c = state.cap;
  drawLive('cap-live', 40, false);
  $('#cap-status') && ($('#cap-status').innerHTML = chip(c.running ? 'Capturing' : 'Stopped', c.running ? 'ok' : 'neutral', c.running ? 'Listening for DHCP packets now.' : 'Not listening. Press Start capture.'));
  const bs = $('#cap-start'), be = $('#cap-stop'); if (bs) bs.disabled = c.running; if (be) be.disabled = !c.running;
  const errs = (c.errors || []).concat(c.err ? [c.err.message || String(c.err)] : []);
  if ($('#cap-err')) $('#cap-err').innerHTML = errs.length ? `<div class="banner error" style="margin:12px 0 0">${esc([...new Set(errs)].join(' | '))}</div>` : '';
  const rows = filteredCap().slice().reverse(), shown = rows.slice(0, 400);
  const counts = {}; c.packets.forEach(p => { counts[p.type] = (counts[p.type] || 0) + 1; });
  const rogues = [...new Set(c.packets.filter(p => p.authorized === false).map(p => p.serverId || p.src))];
  if ($('#cap-summary')) $('#cap-summary').innerHTML = (rogues.length ? `<div class="banner error" style="margin:0 0 10px"><b>Unrecognized DHCP server seen:</b> <span class="mono">${esc(rogues.join(', '))}</span>. Find its switch port and remove it.</div>` : '') +
    Object.keys(PKT).filter(t => counts[t]).map(t => chip(`${t} ${counts[t]}`, PKT[t][0], PKT[t][1])).join(' ') + ` <span class="muted">${rows.length} shown${rows.length > shown.length ? ', newest 400 displayed' : ''}</span>`;
  learnClients(c.packets); loadMakers(shown.map(r => r.mac));
  if ($('#cap-table')) $('#cap-table').innerHTML = table('cap', CAP_COLS, shown, { click: 'open-packet', empty: c.running ? 'Waiting for DHCP packets. Release and renew a lease on another PC to see traffic.' : 'Press Start capture.' });
}
async function pollCap() {
  if (state.page !== 'capture' && state.page !== 'dashboard') return;
  try {
    const c = await data.capture(state.cap.last);
    const changed = (c.packets || []).length > 0 || !!c.running !== state.cap.running || (c.errors || []).length !== (state.cap.errors || []).length;
    state.cap.running = !!c.running; state.cap.errors = c.errors || []; state.cap.err = null;
    if ((c.packets || []).length) { state.cap.packets = state.cap.packets.concat(c.packets); if (state.cap.packets.length > 5000) state.cap.packets.splice(0, state.cap.packets.length - 5000); }
    state.cap.last = Math.max(state.cap.last, c.last || 0);
    if (changed) { if (state.page === 'capture') drawCap(); else { drawDashLive(); drawDashKpis(); } }
  } catch (e) { state.cap.err = e; if (state.page === 'capture') drawCap(); }
}
const pages = { dashboard: pageDashboard, lease: pageLease, servers: pageServers, scopes: pageScopes, activity: pageActivity, capture: pageCapture, failover: pageFailover, help: async () => pageHelp() };
async function afterRender(page) {
  if (page === 'scopes') await loadLeases();
  if (page === 'dashboard') { drawDashKpis(); drawDashOffers(); autoScan(); await ensureCapture(); drawDashLive(); drawDashKpis(); clearInterval(state.capTimer); state.capTimer = setInterval(pollCap, 1500); }
  if (page === 'activity') drawActivity();
  if (page === 'capture') { await ensureCapture(); drawCap(); clearInterval(state.capTimer); state.capTimer = setInterval(pollCap, 1500); }
}
async function show(page) {
  state.page = page;
  const id = ++state.renderId;
  clearInterval(state.capTimer);
  $$('.nav-item').forEach(b => b.classList.toggle('active', b.dataset.page === page));
  $('#page-title').textContent = TITLES[page] || 'My DHCP';
  const view = $('#view');
  view.innerHTML = '<div class="empty">Loading...</div>';
  try {
    const html = await pages[page]();
    if (id !== state.renderId) return;
    view.innerHTML = html;
    await afterRender(page);
  } catch (e) {
    if (id === state.renderId) view.innerHTML = errBox('This page could not load.', e);
  }
}
/* Auto refresh: update the boxes in place. No "Loading", no flicker, scroll position kept. */
async function silentRefresh() {
  if (!$('#drawer').hidden || document.hidden) return;
  const page = state.page;
  try {
    if (page === 'dashboard' && !state.managed) {
      const cl = await data.client().catch(() => null);
      if (cl) { state.dashAd = (cl.adapters || []).find(a => a.dhcpEnabled && a.dhcpServer) || (cl.adapters || [])[0] || null; drawDashKpis(); }
      rescan();
      return;
    }
    if (page === 'capture' || page === 'help') return;      // capture already updates itself every 1.5 s
    const id = ++state.renderId, y = window.scrollY;
    const html = await pages[page]();
    if (id !== state.renderId) return;
    $('#view').innerHTML = html;
    await afterRender(page);
    window.scrollTo(0, y);
  } catch (e) { /* keep what is on screen */ }
}

/* ---------------------------------------------------------------- events */
document.addEventListener('click', async e => {
  const go = e.target.closest('[data-go]'); if (go) return show(go.dataset.go);
  const nav = e.target.closest('.nav-item'); if (nav) return show(nav.dataset.page);
  const el = e.target.closest('[data-action]'); if (!el) return;
  const a = el.dataset.action;
  if (a === 'open-event') {
    const r = (state.rows[el.dataset.id] || [])[Number(el.dataset.i)]; if (!r) return;
    openDrawer(`${r.source}  ${r.id}`, `<div class="callout">${esc(explain(r))}</div>
      <dl class="kv"><dt>Time</dt><dd>${esc(fmt(r.time))}</dd><dt>Source</dt><dd>${esc(r.source)}</dd><dt>Level</dt><dd>${chip(r.level, levelClass(r.level))}</dd><dt>Category</dt><dd>${esc(r.category)}</dd>
      <dt>IP</dt><dd class="mono">${esc(r.ip || '-')}</dd><dt>MAC</dt><dd class="mono">${esc(r.mac || '-')}</dd><dt>Host</dt><dd>${esc(r.host || '-')}</dd></dl>
      <div><b>Message</b><pre class="out">${esc(r.details || r.title)}</pre></div>`);
  } else if (a === 'select-scope') {
    const r = (state.rows[el.dataset.id] || [])[Number(el.dataset.i)]; if (r) { state.scope = r.scopeId; await loadLeases(); $('#lease-area').scrollIntoView({ behavior: 'smooth', block: 'start' }); }
  } else if (a === 'clear-scope') { state.scope = ''; await loadLeases(); }
  else if (a === 'export-leases') downloadCsv('mydhcp-leases.csv', state.leaseCols, state.leaseRows);
  else if (a === 'export-activity') downloadCsv('mydhcp-activity.csv', ACT_COLS, filteredActivity());
  else if (a === 'discover') {
    el.disabled = true; el.textContent = 'Discovering...';
    try { state.discover = await data.discover(state.method, state.method === 'nmap' ? '' : state.scanAdapter); } catch (err) { state.discover = { available: false, message: err.message }; }
    show('servers');
  } else if (a === 'open-convo') {
    const r = (state.rows[el.dataset.id] || [])[Number(el.dataset.i)]; if (!r) return;
    openDrawer(`Conversation ${r.xid}`, `<div class="callout">Client <b class="mono">${esc(r.mac)}</b>${r.host ? ' (' + esc(r.host) + ')' : ''} and server(s) <b class="mono">${esc(r.servers.join(', ') || 'none yet')}</b>. Result: ${esc(r.result)}.</div>
      <ol class="steps">${r.steps.map(p => `<li><div><b>${esc(hm(p.time))} ${esc(p.type)}</b> <span class="mono">${esc(p.src)} to ${esc(p.dst)}</span><br><span class="muted">${esc((PKT[p.type] || [0, ''])[1])}</span>${p.yourIp ? `<br>Address given: <span class="mono">${esc(p.yourIp)}</span>` : ''}${p.requestedIp ? `<br>Address requested: <span class="mono">${esc(p.requestedIp)}</span>` : ''}${p.lease ? `<br>Lease: ${esc(p.lease)}` : ''}${p.router ? `<br>Router: <span class="mono">${esc(p.router)}</span>` : ''}${p.dns ? `<br>DNS: <span class="mono">${esc(p.dns)}</span>` : ''}</div></li>`).join('')}</ol>`);
  } else if (a === 'toggle-known') {
    const id = el.dataset.sid; if (state.knownSet.has(id)) state.knownSet.delete(id); else state.knownSet.add(id);
    saveKnown();
    if (state.page === 'dashboard') { drawDashOffers(); drawDashLive(); drawDashKpis(); } else if (state.page === 'capture') drawCap(); else show(state.page);
  } else if (a === 'dash-scan') { state.discover = null; autoScan();
  } else if (a === 'cap-start') {
    try { const c = await data.captureStart(($('#cap-adapter') || {}).value || ''); state.cap = { packets: c.packets || [], last: c.last || 0, running: !!c.running, errors: c.errors || [] }; }
    catch (err) { state.cap.err = err; }
    drawCap();
  } else if (a === 'cap-stop') {
    try { const c = await data.captureStop(); state.cap.running = !!c.running; state.cap.errors = c.errors || []; } catch (err) { state.cap.err = err; }
    drawCap();
  } else if (a === 'cap-clear') { state.cap.packets = []; drawCap(); }
  else if (a === 'export-cap') downloadCsv('mydhcp-capture.csv', CAP_COLS.concat([{ label: 'Maker', csv: r => makerName(r.mac) }, { label: 'Kind of device', csv: r => clientFacts(r.mac, '').kind }]), filteredCap());
  else if (a === 'find-names') findNames();
  else if (a === 'open-packet') {
    const r = (state.rows[el.dataset.id] || [])[Number(el.dataset.i)]; if (!r) return;
    const rowsKv = [['Time', fmt(r.time)], ['Type', r.type], ['From', r.from + ' ' + r.src], ['To', r.dst], ['Client MAC', r.mac], ['Made by', makerName(r.mac)], ['Kind of device', deviceKind(r.vendor)], ['Host name', r.hostname || clientFacts(r.mac, '').found], ['Transaction', r.xid], ['Client IP', r.clientIp], ['Your IP (given)', r.yourIp], ['Requested IP', r.requestedIp], ['Server ID', r.serverId], ['Lease', r.lease], ['Mask', r.mask], ['Router', r.router], ['DNS', r.dns], ['Domain', r.domain], ['Relay', r.relay], ['Vendor class', r.vendor], ['Message', r.message]].filter(x => x[1]);
    openDrawer(`${r.type} (${r.xid})`, `<div class="callout">${esc((PKT[r.type] || [0, 'DHCP message.'])[1])}</div>${r.authorized === false ? '<div class="banner error">This message came from a server that is NOT in the authorized list.</div>' : ''}<dl class="kv">${rowsKv.map(([k, v]) => `<dt>${esc(k)}</dt><dd class="mono">${esc(v)}</dd>`).join('')}</dl>`);
  } else if (a === 'install-nmap') {
    const ok = await confirmDlg('Install Nmap?', 'This downloads Nmap (with the Npcap packet driver) from the internet using winget and installs it on this PC. It needs Administrator rights and may take a few minutes. A Npcap installer window may appear on screen. Continue?', 'Install Nmap');
    if (!ok) return;
    el.disabled = true; el.textContent = 'Installing...';
    try { const r = await data.installNmap(); state.installOut = r.output || (r.ok ? 'Installed.' : 'Finished, but Nmap was not found afterwards. Press Refresh.'); }
    catch (err) { state.installOut = 'Failed: ' + err.message; }
    show('servers');
  } else if (a === 'renew' || a === 'release-renew') {
    const alias = el.dataset.alias, rel2 = a === 'release-renew';
    const ok = await confirmDlg(rel2 ? 'Release and renew?' : 'Renew lease?', rel2
      ? `This gives up the address on "${alias}" and asks for a new one. Your connection drops for a few seconds and you may get a different address.`
      : `This asks the DHCP server to extend the lease on "${alias}". Normally nothing changes and nothing is interrupted.`, rel2 ? 'Release and renew' : 'Renew');
    if (!ok) return;
    el.disabled = true; const old = el.textContent; el.textContent = 'Working...';
    try { const r = await data.renew(alias, rel2 ? 'release-renew' : 'renew'); state.renewOut = r.output || (r.ok ? 'Done.' : 'No output.'); }
    catch (err) { state.renewOut = 'Failed: ' + err.message; }
    el.textContent = old; show('lease');
  }
});
document.addEventListener('input', e => {
  if (e.target.id === 'lease-q') { state.leaseQ = e.target.value; clearTimeout(state.lt); state.lt = setTimeout(loadLeases, 200); }
  if (e.target.id === 'cap-q') { state.capf.q = e.target.value; drawCap(); }
  if (e.target.id === 'act-q') { state.act.q = e.target.value; drawActivity(); }
});
document.addEventListener('change', e => {
  const t = e.target;
  if (t.id === 'cap-type') { state.capf.type = t.value; drawCap(); }
  else if (t.id === 'cap-rogue') { state.capf.rogue = t.checked; drawCap(); }
  else if (t.name === 'scan-method') { state.method = t.value; try { localStorage.setItem('mydhcp-method', t.value); } catch (x) { /* ignore */ } show('servers'); }
  else if (t.id === 'scan-adapter') { state.scanAdapter = t.value; }
  else if (t.id === 'lease-type') { state.leaseState = t.value; loadLeases(); }
  else if (t.id === 'act-level') { state.act.level = t.value; drawActivity(); }
  else if (t.id === 'act-cat') { state.act.cat = t.value; drawActivity(); }
  else if (t.dataset && t.dataset.src) { state.act.src[t.dataset.src] = t.checked; show('activity'); }
});
$('#server-select').addEventListener('change', e => { state.server = e.target.value; state.scope = ''; show(state.page); });
$('#hours-select').addEventListener('change', e => { state.hours = Number(e.target.value); show(state.page); });
$('#refresh').addEventListener('click', () => show(state.page));
$('#auto').addEventListener('change', e => { clearInterval(state.timer); if (e.target.checked) state.timer = setInterval(silentRefresh, 15000); });
$('#drawer-close').addEventListener('click', closeDrawer);
$('#theme').addEventListener('click', () => {
  const root = document.documentElement, dark = root.dataset.theme === 'dark';
  root.dataset.theme = dark ? 'light' : 'dark'; try { localStorage.setItem('mydhcp-theme', root.dataset.theme); } catch (e) { /* ignore */ }
});
$('#logo').addEventListener('error', function () {
  this.src = 'data:image/svg+xml;utf8,' + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48" rx="10" fill="#0b63c5"/><circle cx="24" cy="14" r="4" fill="#fff"/><circle cx="12" cy="34" r="4" fill="#fff"/><circle cx="36" cy="34" r="4" fill="#fff"/><path d="M24 18v6M24 24 12 30M24 24l12 6" stroke="#fff" stroke-width="2.5" fill="none"/></svg>');
}, { once: true });

/* ---------------------------------------------------------------- exit and closed tab */
let stopped = false;
function showStopped() {
  if (stopped) return;
  stopped = true;
  document.body.innerHTML = '<div style="padding:60px 20px;text-align:center"><h2>My DHCP has stopped</h2><p>You can close this tab.</p></div>';
}
function watchApp() {
  let failures = 0;
  setInterval(async () => {
    if (stopped) return;
    try {
      const r = await api('alive'); failures = 0;
      if (r.stopping) { showStopped(); window.close(); }
    } catch (e) { if (++failures > 6) showStopped(); }
  }, 3000);
  addEventListener('pagehide', () => navigator.sendBeacon('/tab-closed', state.token));
  $('#exit').hidden = false;
  $('#exit').addEventListener('click', async () => { try { await api('exit', { method: 'POST', body: {} }); } catch (e) { /* already gone */ } showStopped(); });
}

/* ---------------------------------------------------------------- who is a client */
// maker: from the MAC address. name: what the device sent in DHCP, or found with Find names. kind: from its DHCP device class.
const who = { makers: {}, asked: new Set(), names: {}, seen: new Map(), state: '', busy: false, note: '' };
const macKey = m => String(m || '').replace(/[^0-9a-f]/gi, '').toUpperCase();
function learnClients(packets) {
  packets.forEach(p => {
    const k = macKey(p.mac); if (!k || p.from === 'server') return;
    const c = who.seen.get(k) || { host: '', cls: '', ip: '' };
    if (p.hostname) c.host = p.hostname; if (p.vendor) c.cls = p.vendor;
    const ip = p.requestedIp || p.clientIp; if (ip && ip !== '0.0.0.0') c.ip = ip;
    who.seen.set(k, c);
  });
  if (who.seen.size > 3000) who.seen.delete(who.seen.keys().next().value);
}
function deviceKind(cls) {
  if (!cls) return '';
  const android = /^android-dhcp-(\d+)/i.exec(cls);
  if (android) return `Android ${android[1]}`;
  if (/^MSFT/i.test(cls)) return 'Windows';
  if (/^dhcpcd/i.test(cls)) return 'Linux or Android';
  if (/^udhcp/i.test(cls)) return 'Small Linux device';
  if (/^(ubuntu|debian|redhat|linux)/i.test(cls)) return 'Linux';
  return `Device class: ${cls}`;
}
function makerName(mac) {
  const k = macKey(mac);
  if (k.length === 12 && (parseInt(k[1], 16) & 2)) return 'Private (random) address';
  const m = who.makers[k];
  return m === 'private' ? 'Private (random) address' : m || '';
}
function clientFacts(mac, host) {
  const k = macKey(mac), c = who.seen.get(k) || {};
  return { name: host || c.host || '', found: who.names[k] || '', maker: makerName(mac), kind: deviceKind(c.cls) };
}
const small = (text, tp) => text ? `<div class="who" ${tp ? tip(tp) : ''}>${esc(text)}</div>` : '';
function makerLine(mac) { return small(makerName(mac), makerName(mac).startsWith('Private') ? 'The device made up this address to hide its maker. Phones, tablets and laptops do this.' : 'Who made the network card or chip, from the MAC address. It may differ from the maker of the product.'); }
function nameLines(mac, host) {
  const f = clientFacts(mac, host);
  return (f.name ? `<div><b>${esc(f.name)}</b></div>` : f.found ? `<div><b ${tip('Name found with Find names (from the router or the device), not sent in DHCP.')}>${esc(f.found)}</b></div>` : '') +
    small(f.kind, 'What the device says it is, in its DHCP messages.');
}
async function loadMakers(macs) {
  const wanted = [...new Set(macs.map(macKey))].filter(k => k.length === 12 && !(k in who.makers) && !who.asked.has(k)).slice(0, 300);
  if (!wanted.length || !data.makers) return;
  wanted.forEach(k => who.asked.add(k));
  try {
    const r = await data.makers(wanted.join(','));
    who.state = r.state;
    if (r.state === 'loading') { setTimeout(() => { wanted.forEach(k => who.asked.delete(k)); redrawClients(); }, 4000); return; }
    wanted.forEach(k => { who.makers[k] = (r.makers || {})[k] || ''; });
    redrawClients();
  } catch (e) { wanted.forEach(k => who.asked.delete(k)); }
}
function redrawClients() { if (state.page === 'dashboard') drawDashLive(); else if (state.page === 'capture') drawCap(); else if (state.page === 'scopes') loadLeases(); }
async function findNames() {
  if (who.busy) return;
  const want = [...who.seen].filter(([k, c]) => c.ip && !c.host && !who.names[k]).slice(0, 64);
  // a server's answer also tells the address of a client that sent none
  buildConvos(state.cap.packets).forEach(c => { const k = macKey(c.mac), s = who.seen.get(k); if (c.ip && s && !s.host && !who.names[k] && !want.some(w => w[0] === k)) want.push([k, { ip: c.ip }]); });
  if (!want.length) { who.note = 'Every client seen already has a name, or has no address to ask about.'; return redrawClients(); }
  who.busy = true; who.note = 'Asking for names…'; redrawClients();
  try {
    const r = await data.names([...new Set(want.map(([, c]) => c.ip))].slice(0, 64).join(','));
    let n = 0; want.forEach(([k, c]) => { const name = (r.names || {})[c.ip]; if (name) { who.names[k] = name; n++; } });
    who.note = n ? `Found ${n} name${n === 1 ? '' : 's'}.` : 'No more names were found. Many small devices have none.';
  } catch (e) { who.note = 'Could not ask for names: ' + e.message; }
  who.busy = false; redrawClients();
}

/* ---------------------------------------------------------------- side panel */
function setSide(small) {
  $('.app').classList.toggle('side-small', small);
  const b = $('#side-toggle');
  b.textContent = small ? '\u00bb' : '\u00ab';
  b.setAttribute('aria-label', small ? 'Open side panel' : 'Collapse side panel');
}
// the choice is remembered; until one is made, narrow windows start collapsed
function savedSide() { try { return localStorage.getItem('mydhcp-side'); } catch (e) { return null; } }
$$('.nav-item').forEach(b => b.setAttribute('data-tip', `${b.textContent.trim()}: ${b.getAttribute('data-tip')}`));
setSide(savedSide() ? savedSide() === 'small' : innerWidth < 1500);
$('#side-toggle').addEventListener('click', () => {
  const small = !$('.app').classList.contains('side-small');
  setSide(small); hideTip();
  try { localStorage.setItem('mydhcp-side', small ? 'small' : 'open'); } catch (e) { /* ignore */ }
});
addEventListener('resize', () => { if (!savedSide()) setSide(innerWidth < 1500); });

/* ---------------------------------------------------------------- start */
(async function init() {
  try { const t = localStorage.getItem('mydhcp-theme'); if (t) document.documentElement.dataset.theme = t; } catch (e) { /* ignore */ }
  try { const m = localStorage.getItem('mydhcp-method'); if (['builtin', 'auto', 'nmap'].includes(m)) state.method = m; } catch (e) { /* ignore */ }
  let info = null;
  try { info = await liveData.ping(); if (info.app !== 'mydhcp') info = null; } catch (e) { info = null; }
  if (info) { state.live = true; data = liveData; watchApp(); }
  else { data = makeDemo(); info = await data.ping(); }
  $('#conn').className = 'conn ' + (state.live ? 'live' : 'demo');
  $('#conn-text').textContent = state.live ? `Live - ${info.computer}` : 'Demo mode (sample data)';
  if (!state.live) setBanner('<div class="banner demo"><b>Demo mode.</b> You are looking at sample data. Start My DHCP on a Windows PC to see your real network.</div>');
  else if (!info.isAdmin) setBanner('<div class="banner demo"><b>Not running as Administrator.</b> Reading data works, but renewing a lease will fail. Start My DHCP as Administrator.</div>');
  const names = info.servers && info.servers.length ? info.servers : [];
  state.managed = names.length > 0;
  state.servers = names; state.server = info.defaultServer || names[0] || '';
  $('#server-select').innerHTML = names.map(n => `<option ${n === state.server ? 'selected' : ''}>${esc(n)}</option>`).join('');
  if (!state.managed) {
    ['scopes', 'failover', 'activity'].forEach(p => { const b = document.querySelector(`.nav-item[data-page="${p}"]`); if (b) b.style.display = 'none'; });
    $$('.tools .field').forEach(f => { f.style.display = 'none'; });
    if (['scopes', 'failover', 'activity'].includes(state.page)) state.page = 'dashboard';
  }
  show(pages[state.page] ? state.page : 'dashboard');
})();
})();
