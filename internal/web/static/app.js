// DNServ dashboard. Plain JavaScript, no build step, no external assets.
// All text from the server is inserted with textContent, never as HTML.
'use strict';

// ---------- helpers ----------

const app = document.getElementById('app');
let csrf = '';
let ME = null;
let timer = null;

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith('on')) {
      // Handlers go through onProxy, so patch can hand an element that
      // stays on the page the handlers of the one drawn in its place.
      const type = k.slice(2);
      if (!el.__on) el.__on = {};
      el.__on[type] = v;
      el.addEventListener(type, onProxy);
    }
    else if (k === 'class') el.className = v;
    else if (k === 'value') el.value = v;
    else if (k === 'checked') el.checked = !!v;
    else if (k === 'disabled') el.disabled = !!v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

function onProxy(e) {
  const f = this.__on && this.__on[e.type];
  return f ? f.call(this, e) : undefined;
}

// fuzzyScore says how well q matches text: higher is better, -1 is no
// match. Every letter of q must appear in order; a plain substring, a match
// at the start of a word and letters close together score higher.
function fuzzyScore(q, text) {
  q = q.toLowerCase().replace(/\s+/g, '');
  text = text.toLowerCase();
  if (!q) return 0;
  const sub = text.indexOf(q);
  if (sub >= 0) return 1000 - sub - (sub === 0 || /[\s.\-_(]/.test(text[sub - 1]) ? 0 : 50);
  let score = 0, last = -1;
  for (const c of q) {
    const i = text.indexOf(c, last + 1);
    if (i < 0) return -1;
    score += i === last + 1 ? 10 : (/[\s.\-_(]/.test(text[i - 1] || ' ') ? 5 : 1);
    last = i;
  }
  return score;
}

function plural(n, one, many) { return fmtNum(n) + ' ' + (n === 1 ? one : many); }

// editDistance is the Damerau-Levenshtein distance between a and b
// (a swapped pair of letters counts as one edit), giving up past max.
function editDistance(a, b, max) {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev2 = null, prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    let best = i;
    for (let j = 1; j <= b.length; j++) {
      let v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (prev2 && i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) v = Math.min(v, prev2[j - 2] + 1);
      cur.push(v);
      best = Math.min(best, v);
    }
    if (best > max) return max + 1;
    prev2 = prev; prev = cur;
  }
  return prev[b.length];
}

// fuzzyFind scores how well a search matches some fields (name, address,
// and so on): higher is better, -1 is no match. Each word typed must match
// one field, as a plain substring, as letters in order ("lvrm" finds
// "Living room"), or with a typo or two against the start of a word
// ("samsnug" finds "Samsung", "iphnoe" finds "iPhone").
function fuzzyFind(q, fields) {
  const terms = q.toLowerCase().split(/\s+/).filter(Boolean);
  if (!terms.length) return 0;
  const texts = fields.filter(Boolean).map(f => String(f).toLowerCase());
  const words = texts.flatMap(t => t.split(/[\s.\-_:,()'’·]+/)).filter(Boolean);
  let total = 0;
  for (const t of terms) {
    let best = -1;
    for (const text of texts) best = Math.max(best, fuzzyScore(t, text));
    if (best < 0 && t.length >= 3 && /[a-z]/.test(t)) {
      const max = t.length >= 7 ? 2 : 1;
      for (const w of words) {
        // Compare with the start of the word too, so a half-typed,
        // misspelled word still finds it.
        const d = Math.min(editDistance(t, w, max), w.length > t.length ? editDistance(t, w.slice(0, t.length), max) : max + 1);
        if (d <= max) best = Math.max(best, 100 - 40 * d);
      }
    }
    if (best < 0) return -1;
    total += best;
  }
  return total;
}

// combo is a select box you can type into: typing narrows the choices with
// fuzzy matching (letters in order, so "lvrm" finds "Living room TV").
// opts.options is [{value, label, detail}]; detail (an IP, say) is shown
// and searched too. With opts.free, any text is a value and the options
// are only suggestions. onchange gets the chosen value.
function combo(opts) {
  let options = opts.options || [];
  let value = opts.value || '';
  let shown = [], active = -1;
  const labelOf = (v) => { const o = options.find(o => o.value === v); return o ? o.label + (o.detail && o.detail !== o.label ? ' · ' + o.detail : '') : v; };
  const input = h('input', { type: 'text', role: 'combobox', 'aria-autocomplete': 'list', 'aria-expanded': 'false', 'aria-label': opts.label,
    placeholder: opts.placeholder || '', spellcheck: 'false', autocomplete: 'off', value: opts.free ? value : (value ? labelOf(value) : '') });
  const list = h('ul', { class: 'combo-list', role: 'listbox', hidden: true });
  const wrap = h('div', { class: 'combo' + (opts.class ? ' ' + opts.class : '') }, input, list);
  const close = () => { list.hidden = true; input.setAttribute('aria-expanded', 'false'); active = -1; };
  const pick = (o) => {
    value = o ? o.value : '';
    input.value = opts.free ? value : (o && o.value ? labelOf(o.value) : '');
    close();
    opts.onchange && opts.onchange(value);
  };
  const draw = () => {
    const q = input.value.trim();
    const typed = !opts.free && value && q === labelOf(value) ? '' : q;
    shown = options.map(o => ({ o, s: fuzzyScore(typed, o.label + ' ' + (o.detail || '') + ' ' + o.value) }))
      .filter(x => x.s >= 0).sort((a, b) => typed ? b.s - a.s : 0).slice(0, 50).map(x => x.o);
    active = shown.length && typed ? 0 : -1;
    list.replaceChildren(...(shown.length ? shown.map((o, i) => h('li', { role: 'option', class: i === active ? 'on' : null, 'aria-selected': String(o.value === value),
      onmousedown: (ev) => { ev.preventDefault(); pick(o); } }, o.label, o.detail && o.detail !== o.label ? h('span', { class: 'muted small' }, ' ', o.detail) : null))
      : [h('li', { class: 'muted small empty' }, opts.free ? 'No suggestions' : 'Nothing matches')]));
    list.hidden = opts.free && !shown.length;
    input.setAttribute('aria-expanded', String(!list.hidden));
  };
  const move = (d) => {
    if (list.hidden) draw();
    if (!shown.length) return;
    active = (active + d + shown.length) % shown.length;
    list.querySelectorAll('li').forEach((li, i) => li.classList.toggle('on', i === active));
    const li = list.children[active];
    li && li.scrollIntoView({ block: 'nearest' });
  };
  input.addEventListener('focus', () => { if (!opts.free) input.select(); draw(); });
  input.addEventListener('input', () => { draw(); if (opts.free) { value = input.value.trim(); opts.oninput && opts.oninput(value); } });
  input.addEventListener('blur', () => {
    close();
    if (!opts.free) input.value = value ? labelOf(value) : ''; // typed text that wasn't picked is dropped
  });
  input.addEventListener('keydown', (ev) => {
    if (ev.key === 'ArrowDown') { ev.preventDefault(); move(1); }
    else if (ev.key === 'ArrowUp') { ev.preventDefault(); move(-1); }
    else if (ev.key === 'Enter') {
      if (!list.hidden && active >= 0) { ev.preventDefault(); pick(shown[active]); }
      else if (opts.free) { close(); opts.onchange && opts.onchange(value); }
    } else if (ev.key === 'Escape' && !list.hidden) { ev.preventDefault(); ev.stopPropagation(); close(); }
  });
  wrap.setOptions = (o) => { options = o; if (!list.hidden) draw(); };
  Object.defineProperty(wrap, 'value', { get: () => value });
  return wrap;
}

// deviceOptions lists devices for a combo, each with its addresses, since
// a device's name is only as good as what the router or DHCP reported.
function deviceOptions(devs, all) {
  const out = all ? [{ value: '', label: all }] : [];
  devs.forEach(d => out.push({ value: d.id || d.addrs[0], label: deviceLabel(d), detail: (d.addrs || []).join(', ') }));
  return out;
}

function render(...nodes) {
  if (timer) { clearInterval(timer); timer = null; }
  app.replaceChildren(...nodes);
  const f = app.querySelector('[autofocus]');
  if (f) f.focus();
}

async function api(method, path, body) {
  const opt = { method, headers: {}, credentials: 'same-origin' };
  if (body !== undefined) {
    opt.headers['Content-Type'] = 'application/json';
    opt.body = JSON.stringify(body);
  }
  if (csrf) opt.headers['X-CSRF-Token'] = csrf;
  const r = await fetch('/api/v1' + path, opt);
  const text = await r.text();
  let data = null;
  if (text) { try { data = JSON.parse(text); } catch (_) { /* not JSON */ } }
  if (data && typeof data.csrf === 'string') csrf = data.csrf;
  if (!r.ok) {
    const e = new Error((data && data.error) || ('Request failed (HTTP ' + r.status + ')'));
    e.status = r.status;
    if (r.status === 401 && ME && ME.signed_in) { ME = null; setTimeout(boot, 0); }
    throw e;
  }
  return data;
}

function msg(kind, text) { return h('div', { class: 'msg ' + kind, role: kind === 'err' ? 'alert' : 'status' }, text); }

// form wires a <form> to an async handler, showing errors in place and
// disabling the submit button while it runs.
function form(attrs, kids, handler) {
  const out = h('div');
  const f = h('form', Object.assign({}, attrs, {
    onsubmit: async (ev) => {
      ev.preventDefault();
      const btns = f.querySelectorAll('button');
      btns.forEach(b => (b.disabled = true));
      out.replaceChildren();
      try {
        const note = await handler(f, ev.submitter);
        delete f.dataset.dirty;
        if (note) out.replaceChildren(note instanceof Node ? note : msg('ok', note));
      } catch (e) {
        out.replaceChildren(msg('err', e.message));
      } finally {
        btns.forEach(b => (b.disabled = false));
      }
    },
  }), kids, out);
  if (f.hasAttribute('data-track')) {
    const mark = () => { f.dataset.dirty = '1'; };
    f.addEventListener('input', mark);
    f.addEventListener('change', mark);
  }
  return f;
}

const val = (f, name) => (f.elements[name] ? f.elements[name].value : '');
const lines = (s) => s.split('\n').map(x => x.trim()).filter(Boolean);
const can = (perm) => !!(ME && ME.perms && ME.perms.includes(perm));
const isAdmin = () => !!(ME && ME.user && ME.user.role === 'admin');
const fmtNum = (n) => (n || 0).toLocaleString();
function fmtTime(t) {
  if (!t || t.startsWith('0001')) return '—';
  return new Date(t).toLocaleString();
}
function ago(t) {
  if (!t || t.startsWith('0001')) return '\u2014';
  const sec = Math.max(0, (Date.now() - new Date(t).getTime()) / 1000);
  if (sec < 90) return 'just now';
  return fmtDur(sec) + ' ago';
}
function fmtDur(sec) {
  const d = Math.floor(sec / 86400), hr = Math.floor(sec / 3600) % 24, m = Math.floor(sec / 60) % 60;
  if (d) return d + 'd ' + hr + 'h';
  if (hr) return hr + 'h ' + m + 'm';
  return m + 'm';
}
const store = {
  get(k) { try { return sessionStorage.getItem('dnserv.' + k); } catch (_) { return null; } },
  set(k, v) { try { v === null ? sessionStorage.removeItem('dnserv.' + k) : sessionStorage.setItem('dnserv.' + k, v); } catch (_) { /* ignore */ } },
};

function download(name, text) {
  const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: 'text/plain' })), download: name });
  document.body.append(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

// tempPass makes a random temporary password that's easy to read out
// (no 0/O or 1/l/I): four groups of four, about 80 bits.
function tempPass() {
  const abc = 'abcdefghjkmnpqrstuvwxyz23456789';
  const r = new Uint32Array(16);
  crypto.getRandomValues(r);
  return [...r].map((x, i) => (i && i % 4 === 0 ? '-' : '') + abc[x % abc.length]).join('');
}

// inviteText is a message an admin can send to a new user.
function inviteText(username, password) {
  return 'You have an account on DNServ, our home network\u2019s DNS filter.\n\n' +
    '1. Open ' + location.origin + '/\n' +
    '2. Sign in as ' + username + ' with the temporary password ' + password + '\n' +
    '3. Set up an authenticator app when asked (for example Google Authenticator, Microsoft Authenticator or 1Password)\n' +
    '4. Then choose your own password under Your account.\n';
}

// deviceName turns a browser's user agent into "Chrome on macOS".
function deviceName(ua) {
  if (!ua) return 'Unknown device';
  const browser = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera' : /Firefox\//.test(ua) ? 'Firefox'
    : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : /curl|python|Go-http/i.test(ua) ? 'Script' : 'Browser';
  const os = /iPhone/.test(ua) ? 'iPhone' : /iPad/.test(ua) ? 'iPad' : /Android/.test(ua) ? 'Android'
    : /Mac OS X|Macintosh/.test(ua) ? 'macOS' : /Windows/.test(ua) ? 'Windows' : /CrOS/.test(ua) ? 'ChromeOS' : /Linux/.test(ua) ? 'Linux' : '';
  return os ? browser + ' on ' + os : browser;
}

function inviteBox(note, username, password) {
  const text = inviteText(username, password);
  return h('div', {},
    msg('ok', note),
    h('p', { class: 'small' }, 'Send them this (it is not shown again):'),
    h('textarea', { class: 'tall', readonly: true, 'aria-label': 'Invite message' }, text),
    h('div', { class: 'actions' }, h('button', { type: 'button', onclick: (ev) => navigator.clipboard.writeText(text).then(() => { ev.target.textContent = 'Copied'; }) }, 'Copy message')));
}

// ---------- constants ----------

const PERMS = {
  'dashboard.view': 'View dashboard',
  'querylog.view': 'View query logs',
  'data.export': 'Export data',
  'domains.allowblock': 'Block or allow domains',
  'rules.edit': 'Edit custom rules',
  'lists.manage': 'Manage blocklists',
  'filtering.pause': 'Pause filtering',
  'devices.manage': 'Manage devices and groups',
  'upstream.manage': 'Change how DNS is resolved',
  'network.manage': 'Change allowed networks',
  'users.manage': 'Manage users (admin)',
  'cluster.manage': 'Manage the cluster (admin)',
  'backups.manage': 'Manage backups (admin)',
  'audit.view': 'View the audit log (admin)',
};
const POWER_PERMS = ['dashboard.view', 'querylog.view', 'data.export', 'domains.allowblock', 'rules.edit', 'lists.manage', 'filtering.pause', 'devices.manage', 'upstream.manage', 'network.manage'];
const VIEWER_PERMS = ['dashboard.view', 'querylog.view', 'filtering.pause'];

const PROVIDERS = {
  cloudflare: { name: 'Cloudflare (1.1.1.1)', note: 'Fast, no filtering of its own.', servers: ['https://cloudflare-dns.com/dns-query', 'tls://one.one.one.one'] },
  quad9: { name: 'Quad9 (9.9.9.9)', note: 'Non-profit; also blocks known malware domains.', servers: ['https://dns.quad9.net/dns-query', 'tls://dns.quad9.net'] },
  mullvad: { name: 'Mullvad', note: 'Privacy-focused, keeps no logs.', servers: ['https://dns.mullvad.net/dns-query', 'tls://dns.mullvad.net'] },
};
const providerFor = (servers) => Object.keys(PROVIDERS).find(k => JSON.stringify(PROVIDERS[k].servers) === JSON.stringify(servers || [])) || 'custom';

const MODES = {
  forward: { title: 'Forwarding (recommended)', note: "Lookups go to a resolver you pick. The public resolvers on the list are encrypted, so your ISP can't see or change them." },
  recursive: { title: 'Full recursion', note: 'DNServ asks the domain servers itself and checks DNSSEC. No single company sees all your lookups, but your ISP can see them.' },
  tunnel: { title: 'Recursion through a VPN', note: 'Full recursion with every lookup sent through a WireGuard VPN, hidden from your ISP.' },
};

// Protection levels are tiers of one list (HaGeZi Multi), so exactly one
// is used. Add-ons stack on top.
const HAGEZI = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/';
const LEVELS = [
  { id: 'off', name: 'Off', note: 'No blocklist. Your own rules still apply.' },
  { id: 'light', name: 'Light', size: 'about 90,000', list: { name: 'HaGeZi Light', url: HAGEZI + 'light.txt' }, note: 'Ads and trackers only. Almost never breaks a site.' },
  { id: 'normal', name: 'Standard', size: 'about 220,000', list: { name: 'HaGeZi Multi Normal', url: HAGEZI + 'multi.txt' }, note: 'Ads, tracking, malware and scams. A good fit for most homes.' },
  { id: 'pro', name: 'Strong', size: 'about 240,000', list: { name: 'HaGeZi Multi Pro', url: HAGEZI + 'pro.txt' }, note: 'Blocks more trackers and telemetry. Now and then a site needs an allow rule.' },
];
// levelSource says which list a level uses, so the choice isn't a black
// box: its name (linked to the HaGeZi project), roughly how many domains it
// holds, and a link to the list itself.
const levelSource = (l) => l.list ? h('span', { class: 'muted small level-src' },
  h('a', { href: 'https://github.com/hagezi/dns-blocklists', target: '_blank', rel: 'noopener' }, l.list.name), ', ', l.size, ' domains, updated daily. ',
  h('a', { href: l.list.url, target: '_blank', rel: 'noopener' }, 'See the list')) : null;
const ADDONS = [
  { name: 'HaGeZi Threat Intelligence', url: HAGEZI + 'tif.txt', title: 'Extra malware and phishing protection', note: 'Fresh lists of scam, phishing and malware domains.' },
];
const PRESET_LISTS = LEVELS.filter(l => l.list).map(l => l.list).concat(ADDONS.map(a => ({ name: a.name, url: a.url })),
  [{ name: 'StevenBlack hosts', url: 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts' }]);
const levelOf = (lists) => {
  const on = new Set((lists || []).filter(l => l.enabled).map(l => l.url));
  const hit = LEVELS.filter(l => l.list && on.has(l.list.url));
  return hit.length ? hit[hit.length - 1].id : 'off';
};
// applyLevel returns lists with exactly the chosen level and add-ons from
// the presets, keeping any other lists the user added.
function applyLevel(lists, level, addons) {
  const managed = new Set(LEVELS.filter(l => l.list).map(l => l.list.url).concat(ADDONS.map(a => a.url)));
  const keep = (lists || []).filter(l => !managed.has(l.url));
  const lv = LEVELS.find(l => l.id === level);
  const out = lv && lv.list ? [{ name: lv.list.name, url: lv.list.url, enabled: true }] : [];
  return out.concat(ADDONS.filter(a => addons.has(a.url)).map(a => ({ name: a.name, url: a.url, enabled: true })), keep);
}

// dnsAddress is what devices should use, judged from how this browser
// reached the dashboard.
function dnsAddress() {
  const host = location.hostname.replace(/^\[|\]$/g, '');
  const isIP = /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':');
  const loopback = host === 'localhost' || host.startsWith('127.') || host === '::1';
  return { host, ok: isIP && !loopback, loopback };
}

function routerHelp() {
  const a = dnsAddress();
  return [
    h('p', {}, "Set your router's DNS server (usually under DHCP or LAN settings) to:"),
    a.loopback ? msg('warn', "You opened the dashboard on this machine itself, so use the machine's LAN address (for example 192.168.1.10), not " + a.host + '.')
      : h('p', {}, h('code', { class: 'big' }, a.host), a.ok ? null : h('span', { class: 'muted small' }, '  (use the IP address this name points to)')),
    h('p', { class: 'muted small' }, "Leave the secondary DNS empty or point it at a second DNServ node. A public one such as 8.8.8.8 lets devices skip filtering. Devices switch over when they reconnect to Wi-Fi."),
  ];
}

// ---------- boot ----------

async function boot() {
  try {
    ME = await api('GET', '/auth/me');
  } catch (e) {
    return render(h('div', { class: 'center' }, h('div', { class: 'card' }, h('h1', {}, 'DNServ'), msg('err', 'Could not reach the node: ' + e.message), h('button', { onclick: boot }, 'Try again'))));
  }
  if (!ME.signed_in) {
    if (ME.setup_needed) {
      let su = {};
      try { su = await api('GET', '/setup'); } catch (_) { /* show setup */ }
      return su.joining ? joinWaiting() : setupAccount();
    }
    if (ME.stage === 'enroll') return enroll();
    if (ME.stage === 'mfa') return mfa();
    return login();
  }
  if (location.hash.startsWith('#sso-error=')) history.replaceState(null, '', location.pathname);
  if (store.get('wizard') && can('upstream.manage')) return setupBasics();
  route();
}

// Moving away from a settings form with unsaved changes asks first.
let shownHash = location.hash, goingBack = false;
const unsaved = () => !!document.querySelector('form[data-dirty]');
window.addEventListener('hashchange', async () => {
  if (!(ME && ME.signed_in)) return;
  if (goingBack) { goingBack = false; return; }
  if (unsaved() && !(await ask('Leave without saving your changes?', 'Leave', false))) {
    goingBack = true;
    location.hash = shownHash;
    return;
  }
  route();
});
window.addEventListener('beforeunload', (ev) => { if (unsaved()) { ev.preventDefault(); ev.returnValue = ''; } });
document.addEventListener('DOMContentLoaded', boot);

// ---------- sign-in pages ----------

function wizardSteps(n) {
  return h('div', { class: 'steps', 'aria-label': 'Step ' + n + ' of 4' }, [1, 2, 3, 4].map(i => h('span', { class: i <= n ? 'on' : '' })));
}

function centered(...kids) { return h('div', { class: 'center' }, h('div', { class: 'card' }, kids)); }

function setupAccount() {
  render(centered(
    wizardSteps(1),
    h('h1', {}, 'Welcome to DNServ'),
    h('p', { class: 'muted' }, "First, prove this is your server. DNServ printed a setup code in its container log when it started. It's in a box headed \u201cDNServ first-run setup\u201d. From a terminal:"),
    h('p', {}, h('code', {}, 'docker logs dnserv')),
    h('p', { class: 'muted small' }, 'Using Portainer, Synology, Unraid or similar? Open the container and look at its log.'),
    form({}, [
      h('label', { for: 'code' }, 'Setup code'),
      h('input', { id: 'code', name: 'code', class: 'code', type: 'text', autocomplete: 'off', placeholder: 'ABCD-EFGH', required: true, autofocus: true }),
      h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Continue')),
    ], async (f) => {
      const code = val(f, 'code');
      await api('POST', '/setup/check', { code });
      setupChoice(code);
    }),
  ));
}

// setupChoice: a new DNServ, or another node for an existing one.
function setupChoice(code) {
  render(centered(
    wizardSteps(1),
    h('h1', {}, 'Is this your first DNServ?'),
    h('div', { class: 'choices' },
      h('button', { class: 'choice', type: 'button', autofocus: true, onclick: () => setupAdmin(code) },
        h('b', {}, 'Yes, set up a new DNServ'), h('span', { class: 'muted small' }, 'Create an admin account and choose your settings.')),
      h('button', { class: 'choice', type: 'button', onclick: () => setupJoin(code) },
        h('b', {}, 'No, add this server to my DNServ'), h('span', { class: 'muted small' }, 'It copies the accounts, settings and blocklists from your other node and stays in sync with it.')),
      h('button', { class: 'choice', type: 'button', onclick: () => setupRestore(code) },
        h('b', {}, 'Restore from a backup'), h('span', { class: 'muted small' }, 'Bring back the accounts and settings from a DNServ backup file.'))),
    h('div', { class: 'actions' }, h('button', { class: 'link', type: 'button', onclick: setupAccount }, 'Back')),
  ));
}

function setupJoin(code) {
  render(centered(
    h('h1', {}, 'Add this server to your DNServ'),
    h('ol', { class: 'steps-list' },
      h('li', {}, 'On your other DNServ, open ', h('b', {}, 'Servers'), ' and choose ', h('b', {}, 'Make a join code'), '.'),
      h('li', {}, 'Copy the join code it shows and paste it here.')),
    form({}, [
      h('label', { for: 'join' }, 'Join code'),
      h('textarea', { id: 'join', name: 'join', class: 'code', rows: 3, autocomplete: 'off', spellcheck: 'false', placeholder: 'DNSJ1-…', required: true, autofocus: true }),
      h('p', { class: 'muted small' }, 'The two servers talk to each other on port 8081. If one is behind a firewall, open that port between them.'),
      h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Join'), h('button', { class: 'link', type: 'button', onclick: () => setupChoice(code) }, 'Back')),
    ], async (f) => {
      await api('POST', '/setup/join', { code, join_code: val(f, 'join'), host: location.hostname });
      joinWaiting();
    }),
  ));
}

// joinWaiting shows progress while the other node sends its settings.
function joinWaiting() {
  const note = h('p', { class: 'muted' }, 'Copying accounts and settings from your other node…');
  render(centered(h('h1', {}, 'Joining your DNServ'), note, h('div', { class: 'spinner', 'aria-hidden': 'true' })));
  const started = Date.now();
  timer = setInterval(async () => {
    let su;
    try { su = await api('GET', '/setup'); } catch (_) { return; }
    if (!su.needed) {
      clearInterval(timer); timer = null;
      render(centered(
        h('h1', {}, 'This server is now part of your DNServ'),
        msg('ok', 'It has the same accounts, settings and blocklists as your other node, and keeps in sync with it.'),
        h('p', {}, 'Sign in with your usual DNServ account. To use it for DNS, add its address to your router as a second DNS server.'),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'button', autofocus: true, onclick: boot }, 'Sign in'))));
    } else if (Date.now() - started > 30000) {
      note.replaceChildren('Still waiting for the other node. Check that both servers can reach each other on port 8081. This page carries on as soon as the settings arrive.');
    }
  }, 1500);
}

function setupAdmin(code) {
  render(centered(
    wizardSteps(1),
    h('h1', {}, 'Create your admin account'),
    h('p', { class: 'muted' }, 'This account can change everything, including other users.'),
    form({}, [
      h('label', { for: 'username' }, 'Username'),
      h('input', { id: 'username', name: 'username', type: 'text', autocomplete: 'username', value: 'admin', required: true }),
      h('label', { for: 'password' }, 'Password'),
      h('input', { id: 'password', name: 'password', type: 'password', autocomplete: 'new-password', minlength: 12, required: true, autofocus: true }),
      h('p', { class: 'muted small' }, 'At least 12 characters. A few random words works well.'),
      h('label', { for: 'confirm' }, 'Confirm password'),
      h('input', { id: 'confirm', name: 'confirm', type: 'password', autocomplete: 'new-password', required: true }),
      h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Create account'), h('button', { class: 'link', type: 'button', onclick: () => setupChoice(code) }, 'Back')),
    ], async (f) => {
      if (val(f, 'password') !== val(f, 'confirm')) throw new Error("The passwords don't match.");
      await api('POST', '/setup', { code, username: val(f, 'username').trim(), password: val(f, 'password') });
      store.set('wizard', '1');
      await boot();
    }),
  ));
}


// ---------- passkeys ----------

// Browsers allow passkeys only on HTTPS (or localhost) and never for an
// IP address.
const isIPHost = (n) => /^[0-9.]+$/.test(n) || n.includes(':') || n.startsWith('[');
const passkeysWork = () => !!(window.PublicKeyCredential && window.isSecureContext && !isIPHost(location.hostname));
const passkeyWhyNot = () => !window.PublicKeyCredential ? "This browser doesn't support passkeys."
  : isIPHost(location.hostname) ? 'Passkeys need the dashboard opened by its name (like dns.example.com) over HTTPS, not by IP address.'
  : 'Passkeys need the dashboard opened over HTTPS. Turn on HTTPS under System → General, then open it by its name.';

const b64u = {
  enc: (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
  dec: (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0)),
};

function pkOptions(o) {
  const x = { ...o, challenge: b64u.dec(o.challenge) };
  if (o.user) x.user = { ...o.user, id: b64u.dec(o.user.id) };
  for (const k of ['excludeCredentials', 'allowCredentials']) if (o[k]) x[k] = o[k].map(c => ({ ...c, id: b64u.dec(c.id) }));
  return x;
}

function pkJSON(c) {
  const r = c.response, out = { id: c.id, rawId: b64u.enc(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || undefined,
    clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {}, response: { clientDataJSON: b64u.enc(r.clientDataJSON) } };
  if (r.attestationObject) {
    out.response.attestationObject = b64u.enc(r.attestationObject);
    if (r.getTransports) out.response.transports = r.getTransports();
  } else {
    out.response.authenticatorData = b64u.enc(r.authenticatorData);
    out.response.signature = b64u.enc(r.signature);
    if (r.userHandle) out.response.userHandle = b64u.enc(r.userHandle);
  }
  return out;
}

function pkError(e) {
  if (e && e.name === 'NotAllowedError') return new Error('The passkey prompt was cancelled or timed out, or there is no passkey for this site on this device.');
  if (e && e.name === 'InvalidStateError') return new Error('This device already has a passkey for your account.');
  return e;
}

// passkeySignIn runs a sign-in ceremony: begin and finish are API paths.
async function passkeySignIn(begin, finish) {
  const b = await api('POST', begin);
  let cred;
  try { cred = await navigator.credentials.get({ publicKey: pkOptions(b.options) }); } catch (e) { throw pkError(e); }
  await api('POST', finish, { ticket: b.ticket, credential: pkJSON(cred) });
  await boot();
}

function passkeyButton(label, begin, finish) {
  const out = h('div');
  const btn = h('button', { type: 'button', onclick: async () => {
    btn.disabled = true;
    out.replaceChildren();
    try { await passkeySignIn(begin, finish); } catch (e) { out.replaceChildren(msg('err', e.message)); btn.disabled = false; }
  } }, label);
  return h('div', { class: 'mt-s' }, btn, out);
}

// ssoNote takes a single sign-on error the server sent back in the
// address (#sso-error=…) and clears it from the address bar.
function ssoNote() {
  const m = /^#sso-error=(.*)$/.exec(location.hash);
  if (!m) return null;
  history.replaceState(null, '', location.pathname);
  let text = m[1];
  try { text = decodeURIComponent(text.replace(/\+/g, ' ')); } catch (_) { /* keep raw */ }
  return msg('err', text);
}

function login() {
  const ssoBox = h('div');
  api('GET', '/auth/sso').then(sso => {
    if (sso.enabled) fill(ssoBox, h('div', { class: 'mt' }, h('button', { type: 'button', class: 'primary', onclick: () => { location.href = '/api/v1/auth/sso/start'; } }, 'Sign in with ' + sso.name),
      h('p', { class: 'muted small mt-s' }, 'Or with your DNServ username and password:')));
  }).catch(() => { /* password only */ });
  render(centered(
    h('h1', {}, 'Sign in'),
    h('p', { class: 'muted' }, 'DNServ on ' + location.hostname),
    ssoNote(),
    ssoBox,
    form({}, [
      h('label', { for: 'username' }, 'Username'),
      h('input', { id: 'username', name: 'username', type: 'text', autocomplete: 'username', required: true, autofocus: true }),
      h('label', { for: 'password' }, 'Password'),
      h('input', { id: 'password', name: 'password', type: 'password', autocomplete: 'current-password', required: true }),
      h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Continue')),
    ], async (f) => {
      await api('POST', '/auth/login', { username: val(f, 'username').trim(), password: val(f, 'password') });
      await boot();
    }),
    passkeysWork() ? h('div', { class: 'mt' }, h('p', { class: 'muted small' }, 'Or skip the password and code:'),
      passkeyButton('Sign in with a passkey', '/auth/passkey/begin', '/auth/passkey/finish')) : null,
  ));
}

function startOver() {
  return h('button', { class: 'link', type: 'button', onclick: async () => { try { await api('POST', '/auth/logout'); } catch (_) { /* ignore */ } csrf = ''; boot(); } }, 'Start over');
}

function mfa() {
  let recovery = false;
  const draw = () => render(centered(
    h('h1', {}, 'Two-factor sign-in'),
    h('p', { class: 'muted' }, recovery
      ? 'Enter one of your recovery codes. Each code works once.'
      : 'Enter the 6-digit code from your authenticator app.'),
    form({}, [
      recovery
        ? h('input', { name: 'code', type: 'text', autocomplete: 'off', placeholder: 'xxxx-xxxx-xxxx', required: true, autofocus: true, 'aria-label': 'Recovery code' })
        : h('input', { name: 'code', class: 'code', type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', pattern: '[0-9 ]{6,7}', maxlength: 7, required: true, autofocus: true, 'aria-label': 'Authentication code' }),
      h('div', { class: 'actions' },
        h('button', { class: 'primary', type: 'submit' }, 'Verify'),
        h('button', { class: 'link', type: 'button', onclick: () => { recovery = !recovery; draw(); } }, recovery ? 'Use the authenticator app' : 'Use a recovery code'),
        startOver()),
    ], async (f) => {
      await api('POST', '/auth/mfa', { code: val(f, 'code') });
      await boot();
    }),
    passkeysWork() && ME && ME.user && ME.user.passkeys > 0
      ? passkeyButton('Use a passkey instead', '/auth/mfa/passkey/begin', '/auth/mfa/passkey/finish') : null,
  ));
  draw();
}

async function enroll() {
  const wizard = !!store.get('wizard');
  render(centered(h('p', { class: 'muted' }, 'Preparing your authenticator setup…')));
  let t;
  try {
    t = await api('POST', '/auth/totp/begin');
  } catch (e) {
    return render(centered(msg('err', e.message), startOver()));
  }
  const secretGroups = t.secret.match(/.{1,4}/g).join(' ');
  render(centered(
    wizard ? wizardSteps(2) : null,
    h('h1', {}, 'Set up two-factor sign-in'),
    h('p', { class: 'muted' }, 'Every DNServ account needs an authenticator app, such as 1Password, Bitwarden, Google Authenticator, Microsoft Authenticator or Authy. Scan this code with it:'),
    t.qr_png ? h('img', { class: 'qr', src: t.qr_png, alt: 'QR code for your authenticator app' }) : null,
    h('details', {}, h('summary', { class: 'small' }, "Can't scan? Enter the key by hand"),
      h('p', { class: 'small' }, 'Account: ', h('b', {}, ME.user ? ME.user.username : ''), ', key: ', h('code', {}, secretGroups), ' (time-based, 6 digits).')),
    form({}, [
      h('label', { for: 'code' }, 'Then enter the 6-digit code it shows'),
      h('input', { id: 'code', name: 'code', class: 'code', type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 7, required: true, autofocus: true }),
      h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Turn on two-factor sign-in'), startOver()),
    ], async (f) => {
      const r = await api('POST', '/auth/totp/confirm', { code: val(f, 'code') });
      ME = await api('GET', '/auth/me');
      recoveryCodes(r.recovery_codes, wizard);
    }),
  ));
}

function recoveryCodes(codes, wizard) {
  const text = 'DNServ recovery codes for ' + (ME.user ? ME.user.username : '') + ' on ' + location.hostname + '\n' +
    'Each code works once. Keep them somewhere safe.\n\n' + codes.join('\n') + '\n';
  const cont = h('button', { class: 'primary', disabled: true, onclick: () => (wizard && can('upstream.manage') ? setupBasics() : boot()) }, 'Continue');
  render(h('div', { class: 'center' }, h('div', { class: 'card' },
    wizard ? wizardSteps(3) : null,
    h('h1', {}, 'Save your recovery codes'),
    h('p', { class: 'muted' }, "If you lose your phone, each of these codes lets you sign in once. They won't be shown again."),
    h('div', { class: 'codes mono' }, codes.map(c => h('div', {}, c))),
    h('div', { class: 'actions' },
      h('button', { type: 'button', onclick: () => download('dnserv-recovery-codes.txt', text) }, 'Download'),
      h('button', { type: 'button', onclick: (ev) => { navigator.clipboard.writeText(text).then(() => { ev.target.textContent = 'Copied'; }); } }, 'Copy')),
    h('label', { class: 'inline' }, h('input', { type: 'checkbox', onchange: (ev) => { cont.disabled = !ev.target.checked; } }), "I've saved these codes"),
    h('div', { class: 'actions' }, cont),
  )));
}

// ---------- first-run basics ----------

async function setupBasics() {
  let s, st;
  try {
    [s, st] = await Promise.all([api('GET', '/settings'), api('GET', '/status')]);
  } catch (e) {
    return render(centered(msg('err', e.message)));
  }
  const eff = s.effective;
  const tunnelOK = st.tunnel_interface_present !== false || eff.Upstream.Mode === 'tunnel';
  const prov = providerFor(eff.Upstream.Servers);
  const onURLs = new Set((eff.Filtering.Lists || []).filter(l => l.enabled).map(l => l.url));

  const providerBox = h('div', { class: 'indent' },
    h('label', { for: 'provider' }, 'Resolver'),
    h('select', { id: 'provider', name: 'provider' },
      Object.entries(PROVIDERS).map(([k, p]) => h('option', { value: k, selected: prov === k }, p.name + ' \u2014 ' + p.note)),
      prov === 'custom' ? h('option', { value: 'custom', selected: true }, 'Keep my custom servers') : null));
  const modeChoice = (m) => {
    const disabled = m === 'tunnel' && !tunnelOK;
    return h('label', { class: 'choice' + (disabled ? ' disabled' : '') },
      h('input', { type: 'radio', name: 'mode', value: m, checked: eff.Upstream.Mode === m, disabled,
        onchange: () => { providerBox.hidden = m !== 'forward'; } }),
      h('span', {}, h('b', {}, MODES[m].title), h('span', { class: 'muted small' }, ' ' + MODES[m].note),
        disabled ? h('span', { class: 'small warn-text' }, ' Needs the VPN setup in deploy/docker-compose.tunnel.yml; no VPN connection was found.') : null,
        m === 'forward' ? providerBox : null));
  };
  providerBox.hidden = eff.Upstream.Mode !== 'forward';
  const level = levelOf(eff.Filtering.Lists);
  const wizBundles = can('lists.manage') ? bundlePicker(null) : null;

  render(h('div', { class: 'center' }, h('div', { class: 'card wide' },
    wizardSteps(4),
    h('h1', {}, 'Choose how DNServ protects you'),
    h('p', { class: 'muted' }, 'The defaults suit most homes. You can change all of this later from the menu (Blocklists, Upstream & cache).'),
    form({}, [
      h('h2', {}, 'Blocking'),
      h('div', { class: 'choices' }, LEVELS.map(l => h('label', { class: 'choice' },
        h('input', { type: 'radio', name: 'level', value: l.id, checked: level === l.id }),
        h('span', {}, h('b', {}, l.name), h('span', { class: 'muted small' }, ' ' + l.note), levelSource(l))))),
      ADDONS.map(a => h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'addon', value: a.url, checked: onURLs.has(a.url) }),
        h('span', {}, h('b', {}, a.title), ' ', h('span', { class: 'muted small' }, a.note)))),

      can('lists.manage') ? h('details', { class: 'mt-s' }, h('summary', {}, 'Also block categories (adult sites, gambling, smart TV tracking…)'), wizBundles) : null,

      h('h2', { class: 'mt' }, 'Privacy'),
      h('div', { class: 'choices' }, ['forward', 'recursive', 'tunnel'].map(modeChoice)),

      h('h2', { class: 'mt' }, 'Extra protection'),
      h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'bypass', checked: eff.Filtering.BlockBypass }),
        h('span', {}, h('b', {}, "Don't let devices skip DNServ"), ' ', h('span', { class: 'muted small' }, 'Blocks browsers and apps from using their own encrypted DNS (and iCloud Private Relay). Good for families. A few apps may then fail to connect.'))),
      can('cluster.manage') ? usageAsk() : null,
      h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save and finish'), h('button', { type: 'button', onclick: setupDone }, 'Skip')),
    ], async (f) => {
      const usage = f.querySelector('input[name=usage]:checked');
      // Keep a default "yes" as the default (its first day stays quiet);
      // only write a real change.
      if (usage) {
        const cur = await api('GET', '/usage').catch(() => ({}));
        if ((usage.value === 'yes') !== (cur.choice === 'yes')) await api('PUT', '/usage', { send: usage.value === 'yes' });
      }
      const mode = f.querySelector('input[name=mode]:checked').value;
      const patch = { upstream_mode: mode };
      const p = val(f, 'provider');
      if (mode === 'forward' && PROVIDERS[p]) patch.upstream_servers = PROVIDERS[p].servers;
      if (can('lists.manage')) {
        const addons = new Set([...f.querySelectorAll('input[name=addon]:checked')].map(i => i.value));
        patch.lists = applyLevel(eff.Filtering.Lists, f.querySelector('input[name=level]:checked').value, addons);
        const have = new Set(patch.lists.map(l => l.url));
        wizBundles.read().forEach(l => { if (!have.has(l.url)) { have.add(l.url); patch.lists.push({ name: l.name, url: l.url, enabled: true }); } });
        patch.block_bypass = f.elements.bypass.checked;
      }
      await api('PATCH', '/settings', patch);
      setupDone();
    }),
  )));
}

// ---------- weekly usage summary ----------

const USAGE_DOC = 'https://github.com/prezmc/DNServ/blob/main/docs/usage-stats.md';
const USAGE_WHAT = 'Once a week, one of your servers sends DNServ\u2019s developers a short anonymous summary: the version, how many servers, rough ranges of devices and lookups, answer speed, and which features are on. Never a domain, an address, a device or server name, or anything anyone looked up. There\u2019s no ID that links one week to the next.';

// usagePreview is a "see exactly what's sent" toggle.
function usagePreview() {
  const box = h('pre', { class: 'code small' }, 'Loading\u2026');
  return h('details', { class: 'mt-s', ontoggle: async (ev) => {
    if (!ev.target.open) return;
    try {
      const u = await api('GET', '/usage?preview=1');
      box.textContent = u.preview ? JSON.stringify(u.preview, null, 2) : (u.preview_error || 'Not available on this server.');
    } catch (e) { box.textContent = e.message; }
  } }, h('summary', {}, 'See exactly what would be sent'), box);
}

// usageAsk is the setup wizard's question. New installs start with the
// summary on, so "Send" is already picked; "No thanks" turns it off before
// anything goes out (nothing is sent in the first day).
function usageAsk() {
  const opt = (value, title, note, checked) => h('label', { class: 'choice' },
    h('input', { type: 'radio', name: 'usage', value, checked }),
    h('span', {}, h('b', {}, title), h('span', { class: 'muted small' }, ' ' + note)));
  return h('div', {},
    h('h2', { class: 'mt' }, 'Help improve DNServ'),
    h('p', { class: 'muted' }, USAGE_WHAT, ' ', h('a', { href: USAGE_DOC, target: '_blank', rel: 'noopener' }, 'Every field, and where it goes')),
    h('div', { class: 'choices', role: 'radiogroup', 'aria-label': 'Weekly usage summary' },
      opt('yes', 'Send a weekly summary', 'On by default. Helps us see how many people run DNServ and how well it works.', true),
      opt('no', 'No thanks', 'Turns it off. Nothing is sent.', false)),
    h('p', { class: 'muted small' }, 'Nothing is sent during the first day, and you can turn it off any time under System → General.'),
    usagePreview());
}

// usageCard is the Settings section for the same choice.
// exportCard sets where every query is also sent: a syslog server, a web
// address taking JSON lines, or both.
function exportCard(ex) {
  const on = !!(ex.syslog || ex.url);
  const st = ex.stats || {};
  const read = (f) => {
    const out = { syslog: val(f, 'xsys').trim(), syslog_proto: f.elements.xproto.value, url: val(f, 'xurl').trim(),
      header: val(f, 'xhdr').trim(), only: f.elements.xonly.checked ? 'blocked' : '' };
    const tok = val(f, 'xtok').trim();
    if (tok) out.token = tok;
    return out;
  };
  const result = h('p', { class: 'small' });
  // Say when lookups (and the token) would cross the network unencrypted.
  const plain = h('p', { class: 'small warn-text' });
  const plainNote = () => {
    if (!f) return;
    const u = val(f, 'xurl').trim(), sys = val(f, 'xsys').trim(), proto = f.elements.xproto.value;
    const bad = [];
    if (/^http:\/\//i.test(u)) bad.push('the web address uses http://');
    if (sys && proto !== 'tls') bad.push('syslog over ' + proto.toUpperCase());
    plain.textContent = bad.length ? 'Not encrypted: ' + bad.join(' and ') + '. Fine on your own network; anywhere else use https:// and TLS so nobody on the way can read who looked up what' + (val(f, 'xtok').trim() || ex.token_set ? ', or your token' : '') + '.' : '';
  };
  let f;
  f = form({}, [
    h('p', { class: 'muted' }, 'Send a copy of every query, as it’s answered, to your own log system: a syslog server, or a web address that takes JSON lines (Vector, Fluent Bit, Logstash, Graylog, Splunk, Loki through an agent). Each server sends its own queries. This sends who looked up what off this server, so only admins can set it.'),
    h('label', { for: 'xsys' }, 'Syslog server'),
    h('div', { class: 'row' },
      h('input', { id: 'xsys', name: 'xsys', type: 'text', value: ex.syslog || '', placeholder: '192.168.1.30:514', spellcheck: 'false', autocapitalize: 'off' }),
      h('select', { name: 'xproto', 'aria-label': 'Syslog protocol' }, [['udp', 'UDP'], ['tcp', 'TCP'], ['tls', 'TLS (encrypted)']].map(([p, t]) => h('option', { value: p, selected: (ex.syslog_proto || 'udp') === p }, t)))),
    h('p', { class: 'muted small' }, 'RFC 5424 messages from app “dnserv”, with the query as JSON. Blocked lookups are sent as notice, the rest as info. TLS (port 6514 unless you give one) needs a certificate the server trusts, for the name or address you enter.'),
    h('label', { for: 'xurl' }, 'Web address'),
    h('input', { id: 'xurl', name: 'xurl', type: 'url', value: ex.url || '', placeholder: 'https://logs.example/ingest', spellcheck: 'false', autocapitalize: 'off' }),
    h('p', { class: 'muted small' }, 'Gets a POST every couple of seconds with one JSON object per line: time, node, client, name, type, result, rcode, ms, rule, list, upstream.'),
    h('div', { class: 'row' },
      h('div', {}, h('label', { for: 'xhdr' }, 'Header (optional)'), h('input', { id: 'xhdr', name: 'xhdr', type: 'text', value: ex.header || '', placeholder: 'Authorization', spellcheck: 'false', autocapitalize: 'off' })),
      h('div', {}, h('label', { for: 'xtok' }, ex.token_set ? 'Replace the token' : 'Token (optional)'), h('input', { id: 'xtok', name: 'xtok', type: 'password', autocomplete: 'off', spellcheck: 'false', placeholder: ex.token_set ? 'Saved; leave empty to keep' : 'Bearer …' }))),
    ex.token_set ? h('p', { class: 'small' }, h('span', { class: 'badge ok' }, 'Token saved'), ' ', h('button', { class: 'link', type: 'button', onclick: async () => {
      try { await api('PUT', '/export', Object.assign(read(f), { token: '' })); toast('Token removed'); route(); } catch (e) { toast(e.message, 'err'); }
    } }, 'Remove token')) : null,
    h('p', { class: 'muted small' }, 'The token is shared with your other servers and never shown again. It isn’t part of backups.'),
    h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'xonly', checked: ex.only === 'blocked' }), h('span', {}, 'Only blocked lookups')),
    on ? h('p', { class: 'muted small' }, 'This server has sent ' + fmtNum(st.sent || 0) + ' queries' + (st.last_sent ? ', last ' + new Date(st.last_sent).toLocaleTimeString() : '') + '.' +
      (st.dropped ? ' ' + fmtNum(st.dropped) + ' couldn’t be queued.' : '') + (st.failed ? ' ' + fmtNum(st.failed) + ' failed to send.' : '')) : null,
    on && st.last_error ? msg('warn', 'Last problem: ' + st.last_error) : null,
    plain,
    result,
    h('div', { class: 'actions' },
      h('button', { class: 'primary', type: 'submit' }, 'Save'),
      h('button', { type: 'button', onclick: async () => {
        result.textContent = 'Sending a test query…'; result.className = 'small muted';
        try { await api('POST', '/export/test', read(f)); result.textContent = 'Sent. Look for test.dnserv.invalid in your logs.'; result.className = 'small ok-text'; }
        catch (e) { result.textContent = e.message; result.className = 'small warn-text'; }
      } }, 'Send a test'),
      on ? h('button', { type: 'button', class: 'danger', onclick: async () => {
        try { await api('PUT', '/export', { syslog: '', url: '' }); toast('Query export turned off'); route(); } catch (e) { toast(e.message, 'err'); }
      } }, 'Turn off') : null),
  ], async (fm) => { await api('PUT', '/export', read(fm)); toast('Saved'); route(); });
  f.addEventListener('input', plainNote);
  f.addEventListener('change', plainNote);
  plainNote();
  return h('div', { class: 'card' }, h('h2', {}, 'Send queries to your log system'), f);
}

async function usageCard() {
  let u;
  try { u = await api('GET', '/usage'); } catch (_) { return null; }
  const set = async (send) => {
    try { await api('PUT', '/usage', { send }); toast(send ? 'Weekly summary turned on. Thank you!' : 'Weekly summary turned off. Nothing more is sent.'); route(); } catch (e) { toast(e.message, 'err'); }
  };
  const state = u.off ? h('p', {}, h('span', { class: 'badge' }, 'Off on this server'), ' ', h('span', { class: 'muted small' }, 'DNSERV_USAGE_REPORT=off is set, so this server never sends it.'))
    : u.choice === 'yes' ? h('p', {}, h('span', { class: 'badge ok' }, u.default ? 'On by default' : 'On'), ' ', h('span', { class: 'muted small' },
      u.sent_at ? 'Last sent ' + ago(u.sent_at) + '.' : u.starts_at ? 'Nothing is sent before ' + new Date(u.starts_at).toLocaleString() + '. Turn it off below if you\u2019d rather not.' : 'The first one goes out within the hour.'))
    : u.choice === 'no' ? h('p', {}, h('span', { class: 'badge' }, 'Off'), ' ', h('span', { class: 'muted small' }, 'Nothing is sent.'))
    : h('p', {}, h('span', { class: 'badge warn' }, u.ask_again ? 'Needs another look' : 'Not decided'), ' ', h('span', { class: 'muted small' }, u.ask_again ? 'This version\u2019s summary holds more than the one you agreed to, so it isn\u2019t sent until you say yes again.' : 'Nothing is sent until you say yes.'));
  return h('div', { class: 'card' },
    h('h2', {}, 'Weekly usage summary'),
    h('p', { class: 'muted' }, USAGE_WHAT, ' It goes to ', h('code', {}, new URL(u.url).host), ', which keeps no IP addresses. ', h('a', { href: USAGE_DOC, target: '_blank', rel: 'noopener' }, 'Every field, and where it goes')),
    state,
    h('div', { class: 'actions' },
      u.choice === 'yes' ? h('button', { type: 'button', onclick: () => set(false) }, 'Turn off')
        : [h('button', { class: 'primary', type: 'button', onclick: () => set(true) }, 'Send a weekly summary'), u.choice === '' ? h('button', { type: 'button', onclick: () => set(false) }, 'No thanks') : null]),
    usagePreview(),
    u.last ? h('details', { class: 'mt-s' }, h('summary', {}, 'The last summary sent'), h('pre', { class: 'code small' }, JSON.stringify(u.last, null, 2))) : null);
}

function setupDone() {
  store.set('wizard', null);
  const seen = h('div', { 'aria-live': 'polite' });
  render(centered(
    h('h1', {}, "You're set up"),
    h('p', {}, 'Last step: send your devices to DNServ.'),
    routerHelp(),
    seen,
    h('div', { class: 'actions' }, h('button', { class: 'primary', onclick: () => { location.hash = '#/'; boot(); } }, 'Open the dashboard'),
      isAdmin() ? h('button', { onclick: () => { location.hash = '#/import'; boot(); } }, 'Import from AdGuard Home or Pi-hole') : null),
  ));
  // Show devices as they arrive, so it's clear the router change worked.
  const poll = async () => {
    let ds;
    try { ds = await api('GET', '/devices'); } catch (_) { return; }
    ds = ds.filter(d => d.queries > 0);
    fill(seen, h('h3', {}, 'Devices using DNServ'),
      ds.length ? h('ul', {}, ds.slice(0, 8).map(d => h('li', {}, deviceLabel(d), ' ', h('span', { class: 'muted small' }, ago(d.last_seen)))))
        : h('p', { class: 'muted small' }, h('span', { class: 'dot' }), 'Waiting for the first device\u2026 (devices pick up the change when they reconnect to Wi\u2011Fi)'));
  };
  poll();
  timer = setInterval(() => { if (!document.hidden) poll(); }, 3000);
}

// ---------- app shell ----------

// Settings cards, by the address of the page that shows them. Each menu
// entry under Filtering, Network and System that edits settings is the
// Settings page narrowed to its cards; #/settings still shows them all.
const SETTINGS_PAGES = {
  blocklists: ['filtering'],
  services: ['services'],
  rules: ['rules'],
  upstream: ['upstream', 'cache'],
  risk: ['risk', 'geo', 'abusech', 'virustotal'],
  general: ['timezone', 'networks', 'history', 'export', 'https', 'usage'],
};
const settingsPage = (key) => (main) => settings(main, key);

// ROUTES is the menu, in order. group starts a heading in the menu.
const ROUTES = [
  { path: '', title: 'Dashboard', page: dashboard, show: () => true },
  { path: 'queries', title: 'Query log', page: queries, show: () => can('querylog.view'), group: 'Activity' },
  { path: 'analytics', title: 'Analytics', page: analyticsPage, show: () => can('dashboard.view'), group: 'Activity' },
  { path: 'traffic', title: 'Traffic map', page: trafficPage, show: () => can('dashboard.view'), group: 'Activity' },
  { path: 'security', title: 'Security', page: securityPage, show: () => can('dashboard.view'), group: 'Activity' },
  { path: 'performance', title: 'Performance', page: performancePage, show: () => can('dashboard.view'), group: 'Activity' },
  { path: 'reports', title: 'Device reports', page: reportsPage, show: () => can('querylog.view'), group: 'Activity' },
  { path: 'blocklists', title: 'Blocklists', page: settingsPage('blocklists'), show: () => can('lists.manage'), group: 'Filtering' },
  { path: 'services', title: 'Blocked services', page: settingsPage('services'), show: () => can('lists.manage'), group: 'Filtering' },
  { path: 'rules', title: 'Custom rules', page: settingsPage('rules'), show: () => can('rules.edit'), group: 'Filtering' },
  { path: 'devices', title: 'Devices & groups', page: devices, show: () => true, group: 'Network' },
  { path: 'names', title: 'Local names', page: localNames, show: () => can('network.manage'), group: 'Network' },
  { path: 'upstream', title: 'Upstream & cache', page: settingsPage('upstream'), show: () => can('upstream.manage'), group: 'Network' },
  { path: 'cluster', title: 'Servers', page: clusterPage, show: () => can('cluster.manage'), group: 'System' },
  { path: 'users', title: 'Users', page: users, show: () => can('users.manage'), group: 'System' },
  { path: 'backups', title: 'Backups & restore', page: backupsPage, show: () => can('backups.manage'), group: 'System' },
  { path: 'updates', title: 'Updates', page: updatesPage, show: () => can('cluster.manage'), group: 'System' },
  { path: 'risk', title: 'Risk scoring', page: settingsPage('risk'), show: () => can('lists.manage'), group: 'System' },
  { path: 'audit', title: 'Audit log', page: audit, show: () => can('audit.view'), group: 'System' },
  { path: 'general', title: 'General', page: settingsPage('general'), show: () => can('network.manage') || isAdmin() || can('cluster.manage'), group: 'System' },
  { path: 'settings', title: 'Settings', page: settingsPage(''), show: () => ['upstream.manage', 'network.manage', 'lists.manage', 'rules.edit'].some(can) || isAdmin(), hidden: true },
  { path: 'import', title: 'Import from AdGuard Home or Pi-hole', page: importPage, show: isAdmin, hidden: true },
  { path: 'account', title: 'Your account', page: account, show: () => true, hidden: true },
];

// hashParams reads ?a=b from the hash (#/queries?client=x).
function hashParams() {
  const i = location.hash.indexOf('?');
  return new URLSearchParams(i < 0 ? '' : location.hash.slice(i + 1));
}

function route() {
  const path = location.hash.replace(/^#\/?/, '').replace(/\?.*$/, '');
  const r = ROUTES.find(x => x.path === path && x.show()) || ROUTES[0];
  const menu = h('button', { type: 'button', class: 'menu', 'aria-expanded': 'false', 'aria-controls': 'navlinks', onclick: () => {
    const open = nav.classList.toggle('open');
    menu.setAttribute('aria-expanded', String(open));
  } }, r.title + ' \u25be');
  const nav = h('nav', { class: 'side', 'aria-label': 'Main' },
    h('div', { class: 'brand' }, h('a', { href: '#/', class: 'logo' }, h('img', { src: 'logo.svg', alt: '', width: 26, height: 26 }), h('span', {}, 'DN', h('b', {}, 'Serv'))), menu),
    h('div', { id: 'navlinks', class: 'links' }, navSearch(),
      ROUTES.filter(x => x.show() && !x.hidden).map((x, i, shown) => [
        x.group && (i === 0 || shown[i - 1].group !== x.group) ? h('div', { class: 'nav-group' }, x.group) : null,
        h('a', { href: '#/' + x.path, class: x === r ? 'active' : '', 'aria-current': x === r ? 'page' : null }, navIcon(x.path), x.title,
          x.path === 'updates' ? h('span', { class: 'nav-new', id: 'nav-update', hidden: true, title: 'A new version is available' }, 'new') : null)])),
    h('div', { class: 'spacer' }),
    h('a', { href: '#/account', class: 'who' + (r.path === 'account' ? ' active' : ''), title: 'Your account: password, two-factor, passkeys, API tokens', 'aria-current': r.path === 'account' ? 'page' : null },
      h('span', { class: 'avatar', 'aria-hidden': 'true' }, (ME.user.username || '?').slice(0, 1).toUpperCase()), h('span', {}, ME.user.username, h('span', { class: 'role' }, ME.user.role + ' \u00b7 your account'))),
    h('button', { class: 'link', onclick: async () => { try { await api('POST', '/auth/logout'); } catch (_) { /* ignore */ } csrf = ''; ME = null; boot(); } }, 'Sign out'));
  const main = h('main', {});
  shownHash = location.hash;
  render(h('div', { class: 'shell' }, nav, main));
  document.title = r.title + ' · DNServ';
  r.page(main);
  updateNotice();
}

// updateNotice marks the Updates menu entry when a newer version is out.
// It asks at most every 10 minutes (the servers check the registry every
// few hours themselves).
let updateSeen = { at: 0, available: false };
async function updateNotice() {
  if (!can('cluster.manage')) return;
  if (Date.now() - updateSeen.at > 10 * 60 * 1000) {
    updateSeen.at = Date.now();
    try { const d = await api('GET', '/updates'); updateSeen.available = !!(d.available && !d.skipped); } catch (_) { /* ignore */ }
  }
  const b = document.getElementById('nav-update');
  if (b) b.hidden = !updateSeen.available;
}

// navIcon is a small line icon for a menu entry (24px grid, drawn in
// the text colour so it follows the theme).
const NAV_ICONS = {
  '': 'M4 13h6V4H4zM14 20h6v-9h-6zM14 8h6V4h-6zM4 20h6v-3H4z',
  devices: 'M3 5h18v11H3zM8 20h8M12 16v4',
  analytics: 'M4 20V10M10 20V4M16 20v-7M22 20H2',
  performance: 'M13 3 4 14h7l-1 7 9-11h-7z',
  reports: 'M6 3h9l4 4v14H6zM15 3v4h4M9 17v-3M12 17v-6M15 17v-4',
  security: 'M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6zM12 8v5M12 16v.5',
  traffic: 'M3 6h3M3 18h3M6 6c6 0 6 6 12 6M6 18c6 0 6-6 12-6M18 12h3',
  queries: 'M4 6h16M4 12h16M4 18h10',
  names: 'M4 4h10l6 6v10H4zM14 4v6h6M8 14h8M8 17h5',
  settings: 'M4 7h10M18 7h2M4 17h4M12 17h8M14 4v6M8 14v6',
  users: 'M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM2 21c0-4 3-6 7-6s7 2 7 6M17 4a4 4 0 0 1 0 7M22 21c0-3-1.5-5-4-5.6',
  cluster: 'M10 5a2 2 0 1 0 4 0 2 2 0 1 0-4 0M3 19a2 2 0 1 0 4 0 2 2 0 1 0-4 0M17 19a2 2 0 1 0 4 0 2 2 0 1 0-4 0M12 7v4M12 11l-6 6M12 11l6 6',
  backups: 'M4 7c0-2 16-2 16 0v10c0 2-16 2-16 0zM4 7c0 2 16 2 16 0M4 12c0 2 16 2 16 0',
  audit: 'M9 4h6v3H9zM6 6H5v15h14V6h-1M9 12h6M9 16h4',
  updates: 'M12 4v11M7 10l5 5 5-5M5 20h14',
  blocklists: 'M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6zM8.5 12l2.5 2.5 4.5-5',
  services: 'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z',
  rules: 'M8 6l-5 6 5 6M16 6l5 6-5 6M14 4l-4 16',
  upstream: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM3 12h18M12 3c2.5 2.5 3.5 5.5 3.5 9s-1 6.5-3.5 9c-2.5-2.5-3.5-5.5-3.5-9s1-6.5 3.5-9',
  risk: 'M12 4l9 16H3zM12 10v4M12 17v.5',
  general: 'M4 7h10M18 7h2M4 17h4M12 17h8M14 4v6M8 14v6',
  account: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21c0-4 4-6 8-6s8 2 8 6',
};
function navIcon(path) {
  const d = NAV_ICONS[path];
  return d ? svg('svg', { viewBox: '0 0 24 24', class: 'ico', 'aria-hidden': 'true' }, svg('path', { d })) : null;
}

function fill(el, ...kids) { el.replaceChildren(...kids.flat(Infinity).filter(k => k !== null && k !== undefined && k !== false)); }
function page(main, title, ...kids) { fill(main, h('h1', {}, title), kids); }

// ---------- dashboard ----------

const DASH_RANGES = ['24h', '7d', '30d'];

// sparkline is a tiny trend line for a dashboard tile.
function sparkline(values) {
  const max = Math.max(...values), n = values.length;
  if (!(max > 0)) return null;
  const pts = values.map((v, i) => (100 * i / (n - 1)).toFixed(1) + ',' + (30 - 27 * v / max).toFixed(1));
  return svg('svg', { viewBox: '0 0 100 32', preserveAspectRatio: 'none', class: 'spark', 'aria-hidden': 'true' },
    svg('path', { d: 'M0,32L' + pts.join('L') + 'L100,32Z', class: 'area' }),
    svg('path', { d: 'M' + pts.join('L'), class: 'stroke' }));
}

// serversCard shows which server answered what: each one's share of the
// queries, blocks, cache answers and response time, so a cluster's split
// of the work (and a server that has gone quiet) is easy to see.
function serversCard(sum, s) {
  const nodes = (sum.nodes || []).filter(n => n.name);
  if (!nodes.length) return null;
  const total = nodes.reduce((a, n) => a + (n.counts ? n.counts.total : 0), 0);
  const leader = s.cluster && s.cluster.nodes > 1 ? s.cluster.leader : '';
  const self = s.cluster && s.cluster.name;
  const pct = (a, b) => (b ? fmtPct(a / b) : '—');
  return h('div', { class: 'card d-servers' },
    h('div', { class: 'row spread' }, h('h2', {}, nodes.length > 1 ? 'Servers' : 'Server'), can('cluster.manage') ? h('a', { href: '#/cluster', class: 'small' }, 'Details') : null),
    // One block per server (name, then its numbers), so it fits the
    // narrow dashboard column at any width.
    h('div', { class: 'servers' }, nodes.map(n => {
      const c = n.counts || { total: 0, blocked: 0, cached: 0, ms_sum: 0 };
      const stat = (label, v, sub) => h('div', { class: 'stat' }, h('div', { class: 'muted small' }, label), h('div', { class: 'num' }, v), sub ? h('div', { class: 'muted small' }, sub) : null);
      return h('div', { class: 'server' },
        h('div', { class: 'row' }, h('span', { class: 'nowrap' }, h('span', { class: 'dot ' + (n.ok ? 'ok' : 'bad') }), h('b', {}, n.name)),
          n.name === leader ? h('span', { class: 'badge accent' }, 'leader') : null,
          n.name === self && nodes.length > 1 ? h('span', { class: 'muted small' }, 'this one') : null),
        n.ok ? bar(c.total, Math.max(...nodes.map(x => (x.counts ? x.counts.total : 0)))) : h('div', { class: 'small bad-text' }, n.error || 'not answering'),
        n.ok ? h('div', { class: 'stats' },
          stat('Queries', fmtNum(c.total), nodes.length > 1 ? pct(c.total, total) + ' of all' : null),
          stat('Blocked', pct(c.blocked, c.total)),
          stat('Cache', pct(c.cached, c.total - c.blocked - (c.local || 0))),
          stat('Avg', c.total ? fmtMs(c.ms_sum / c.total) : '—')) : null);
    })),
    h('p', { class: 'muted small' }, 'Answers each server gave its devices. Devices pick a server themselves, so an even split is not expected.'));
}

// listChangedCell says when a list's owner last changed it, and warns
// when a list looks abandoned.
function listChangedCell(l) {
  if (!l.changed) return h('td', { class: 'muted nowrap', title: 'The list doesn’t say, and no new version has arrived since DNServ started keeping track.' }, 'not known yet');
  const how = { list: 'From the date in the list itself.', server: 'From the date the list’s server gave.', seen: 'When a download first brought new contents.', repo: 'When the file last changed in its GitHub project.' }[l.changed_from] || '';
  const days = (Date.now() - new Date(l.changed).getTime()) / 86400000;
  return h('td', { class: 'nowrap', title: how },
    days > 180 ? h('span', { class: 'badge warn', title: how + ' Not changed in over 6 months: it may no longer be maintained.' }, ago(l.changed)) : ago(l.changed));
}

// ---------- keeping the dashboard still ----------
//
// The dashboard redraws itself every few seconds. Three things keep the
// card someone is reading where it is:
//  - patch updates a card in place (text, numbers, bars) instead of
//    swapping it for a new one, so hover text and selections survive;
//  - steady holds the height of every card on screen: a card may grow but
//    doesn't shrink while it's in view (one out of view settles to its
//    natural height, which moves nothing that can be seen), and when a
//    card above the one being read changes, the page scrolls by the same
//    amount;
//  - the heights cards had are remembered in this browser, so after a
//    reload, or a change of period, each card's place is kept by a
//    placeholder of the same height until its data is in.
// (Browsers' own scroll anchoring is off for the dashboard, since not all
// of them have it and it picks its own anchor.)

// dashKey is a dashboard part's name: its d-… class.
function dashKey(el) {
  if (!el || el.nodeType !== 1) return '';
  for (const c of el.classList) if (c.startsWith('d-')) return c;
  return '';
}

// DASH_UNHELD are parts that come and go as a whole (the pause banner,
// the arrange bar, the version line), whose height isn't held.
const DASH_UNHELD = new Set(['d-pause', 'd-arrange', 'd-ver']);

// dashParts are the dashboard's grid items that hold their height.
function dashParts(dash) {
  return [...dash.querySelectorAll('.dash > *, .dash > div:not(.card) > *, .dash .cols > *')]
    .filter(el => { const k = dashKey(el); return k && !DASH_UNHELD.has(k) && !el.classList.contains('cols'); });
}

// morph makes a (on the page) look and act like b (just drawn), keeping
// a's elements where their kind matches; it returns the node now shown.
function morph(a, b) {
  if (a === b) return a;
  if (a.nodeType !== b.nodeType || a.nodeName !== b.nodeName || dashKey(a) !== dashKey(b) || (a.classList && a.classList.contains('skel'))) {
    a.replaceWith(b);
    return b;
  }
  if (a.nodeType !== 1) {
    if (a.nodeValue !== b.nodeValue) a.nodeValue = b.nodeValue;
    return a;
  }
  // Styles go through the style object: the page's content security
  // policy blocks setting a style attribute.
  for (const at of [...a.attributes]) if (at.name !== 'style' && !b.hasAttribute(at.name)) a.removeAttribute(at.name);
  for (const at of b.attributes) if (at.name !== 'style' && a.getAttribute(at.name) !== at.value) a.setAttribute(at.name, at.value);
  if (a.style && a.style.cssText !== b.style.cssText) a.style.cssText = b.style.cssText;
  if (a.__on || b.__on) {
    for (const t of Object.keys(b.__on || {})) if (!a.__on || !a.__on[t]) a.addEventListener(t, onProxy);
    a.__on = b.__on || {};
  }
  if ('value' in b && /^(INPUT|SELECT|TEXTAREA)$/.test(a.nodeName)) {
    if (a !== document.activeElement && a.value !== b.value) a.value = b.value;
    if (a.checked !== b.checked) a.checked = b.checked;
  }
  morphKids(a, [...b.childNodes]);
  return a;
}

// morphKids makes parent's children match kids: parts with a name are
// matched by name, others by place.
function morphKids(parent, kids) {
  const named = new Map();
  for (const c of parent.children) { const k = dashKey(c); if (k) named.set(k, c); }
  let ref = parent.firstChild;
  for (const k of kids) {
    const key = dashKey(k);
    let cur = null;
    if (key) { cur = named.get(key) || null; named.delete(key); } else if (ref && !dashKey(ref)) cur = ref;
    if (!cur) { parent.insertBefore(k, ref); continue; }
    if (cur !== ref) parent.insertBefore(cur, ref);
    ref = morph(cur, k).nextSibling;
  }
  while (ref) { const n = ref.nextSibling; ref.remove(); ref = n; }
}

// patch redraws box with kids, in place, keeping the page still.
function patch(box, ...kids) {
  steady(() => morphKids(box, kids.flat(Infinity).filter(k => k !== null && k !== undefined && k !== false)));
}

// dashHeightsKey names the remembered heights for this width of
// dashboard: cards wrap differently at other widths.
const dashHeightsKey = (dash) => 'dash-heights:' + Math.round(dash.clientWidth / 40);
function dashHeights(dash) {
  try { return JSON.parse(localStorage.getItem(dashHeightsKey(dash)) || 'null'); } catch (_) { return null; }
}

// holdHeights sets each part's least height: its natural height, or for a
// part on screen at least the height it had before.
function holdHeights(dash) {
  const w = dash.clientWidth;
  if (dash.__w !== w) { dash.__w = w; dash.__held = {}; }
  const parts = dashParts(dash);
  if (!parts.length) return;
  for (const el of parts) { el.style.minHeight = ''; el.style.alignSelf = 'start'; }
  const nat = parts.map(el => el.getBoundingClientRect());
  const vh = window.innerHeight, seen = {};
  parts.forEach((el, i) => {
    el.style.alignSelf = '';
    const k = dashKey(el), r = nat[i];
    if (!r.height) return; // hidden
    if (!el.classList.contains('skel')) seen[k] = Math.round(r.height);
    // The held height counts from where the part is on screen now.
    const onScreen = r.top < vh && r.top + Math.max(r.height, dash.__held[k] || 0) > 0;
    // A placeholder keeps its place until its card is in, on screen or not.
    const held = onScreen || el.classList.contains('skel') ? Math.max(r.height, dash.__held[k] || 0) : r.height;
    dash.__held[k] = held;
    if (held > r.height + 0.5) el.style.minHeight = held + 'px';
  });
  if (Object.keys(seen).length) {
    try {
      const all = { ...(dashHeights(dash) || {}), ...seen };
      localStorage.setItem(dashHeightsKey(dash), JSON.stringify(all));
    } catch (_) { /* per viewer only */ }
  }
}

// dashRelease lets a part shrink at its next redraw: for when the user
// changed what it shows (the traffic map back on all devices), rather
// than a refresh that should keep the page still.
function dashRelease(key) {
  const dash = document.querySelector('.dash');
  if (!dash) return;
  if (dash.__held) delete dash.__held[key];
  dash.querySelectorAll('.' + key).forEach(el => { el.style.minHeight = ''; });
}

// dashAnchor is the part being read: the one under the pointer, else the
// one a third of the way down the screen, else the first one in view.
let dashPointer = null;
document.addEventListener('pointermove', (e) => { dashPointer = { x: e.clientX, y: e.clientY }; }, { passive: true });
document.addEventListener('pointerleave', () => { dashPointer = null; });
function dashAnchor(dash) {
  const parts = dashParts(dash).map(el => [el, el.getBoundingClientRect()]).filter(([, r]) => r.height);
  const at = (x, y) => parts.find(([, r]) => r.left <= x && x <= r.right && r.top <= y && y <= r.bottom);
  const hit = (dashPointer && at(dashPointer.x, dashPointer.y)) ||
    parts.find(([, r]) => r.top <= window.innerHeight / 3 && r.bottom >= window.innerHeight / 3) ||
    parts.find(([, r]) => r.bottom > 0);
  return hit ? { key: dashKey(hit[0]), top: hit[1].top } : null;
}

// steady redraws part of the dashboard without moving what the user is
// looking at.
function steady(redraw) {
  const dash = document.querySelector('.dash');
  const se = document.scrollingElement || document.documentElement;
  if (!dash) { redraw(); return; }
  // At the very top of a page still loading, nothing is being read yet.
  const anchor = dash.__pin && !dash.__ready ? dash.__pin : se.scrollTop > 0 || dash.__ready ? dashAnchor(dash) : null;
  redraw();
  holdHeights(dash);
  if (!anchor) return;
  const now = dash.querySelector('.' + anchor.key);
  if (now) {
    const d = now.getBoundingClientRect().top - anchor.top;
    if (Math.abs(d) >= 1) se.scrollTop += d;
  }
}

// The dashboard remembers how far down it was scrolled when the page is
// left, so a reload opens it at the same place (its placeholders give it its height at once). The
// browser's own restoring is off: it runs before the page is drawn.
if ('scrollRestoration' in history) history.scrollRestoration = 'manual';
const dashSaveScroll = () => {
  const dash = document.querySelector('.dash');
  if (!dash || !dash.__ready) return;
  const y = Math.round((document.scrollingElement || document.documentElement).scrollTop);
  const at = dashAnchor(dash);
  try { sessionStorage.setItem('dash-scroll', JSON.stringify({ hash: location.hash, y, ...(at || {}) })); } catch (_) { /* per tab only */ }
};
window.addEventListener('pagehide', dashSaveScroll);
document.addEventListener('visibilitychange', () => { if (document.hidden) dashSaveScroll(); });
let dashRestored = false;
function dashRestoreScroll() {
  if (dashRestored) return;
  dashRestored = true;
  // Saved as the page was left (a reload, or going to another site and
  // back), for this same dashboard address.
  let saved = null;
  try { saved = JSON.parse(sessionStorage.getItem('dash-scroll') || 'null'); sessionStorage.removeItem('dash-scroll'); } catch (_) { return; }
  if (!saved || saved.hash !== location.hash || !(saved.y > 0)) return;
  (document.scrollingElement || document.documentElement).scrollTop = saved.y;
  // Until the cards are in, the one that was being read is kept where it
  // was on screen, unless the user scrolls first.
  const dash = document.querySelector('.dash');
  if (!dash || !saved.key) return;
  dash.__pin = { key: saved.key, top: saved.top };
  const unpin = () => { dash.__pin = null; ['wheel', 'touchstart', 'keydown'].forEach(t => window.removeEventListener(t, unpin)); };
  ['wheel', 'touchstart', 'keydown'].forEach(t => window.addEventListener(t, unpin, { passive: true }));
  steady(() => {});
}
// A change of window width lets every card settle to its new height.
let dashResizeT = 0;
window.addEventListener('resize', () => {
  clearTimeout(dashResizeT);
  dashResizeT = setTimeout(() => { if (document.querySelector('.dash')) steady(() => {}); }, 150);
});

// dashSkeletons puts a placeholder where each card will be, as tall as it
// was last time in this browser, so the page has its full height (and a
// reload its scroll position) before any data is in.
const DASH_SKEL_DEFAULT = { 'd-note': 20, 'd-tiles': 120, 'd-chart': 300, 'd-flow': 460, 'd-lists': 220 };
function dashSkeletons(dash, boxes, cards) {
  const known = dashHeights(dash);
  const hidden = new Set(cards.filter(c => c.hidden).map(c => 'd-' + c.name));
  dash.__held = {}; dash.__w = dash.clientWidth;
  for (const [box, keys] of boxes) {
    fill(box, keys.filter(k => !hidden.has(k)).map(k => {
      const ht = known ? known[k] : DASH_SKEL_DEFAULT[k] || 240;
      if (!ht) return null; // not shown last time
      dash.__held[k] = ht;
      const el = h(k === 'd-note' ? 'p' : 'div', { class: (k === 'd-note' ? 'small ' : 'card ') + 'skel ' + k, 'aria-hidden': 'true' });
      el.style.minHeight = ht + 'px';
      return el;
    }));
  }
}

// fmtEvery says how often a beat repeats: every 30 s, every 5 min.
function fmtEvery(sec) {
  if (sec < 90) return 'every ' + sec + ' s';
  if (sec < 5400) return 'every ' + Math.round(sec / 60) + ' min';
  return 'every ' + Math.round(sec / 3600) + ' h';
}

// beaconsCard lists names devices look up on a steady beat, which is how
// analytics, telemetry and trackers usually behave. Hovering a row shows
// the devices; the buttons block or allow the name.
async function beaconsCard(box) {
  let d;
  try { d = await api('GET', '/analytics/beacons?range=24h&limit=6'); } catch (_) { return; }
  if (!d.detail) { patch(box); return; }
  const rows = d.domains || [];
  const who = (x) => (x.who || []).map(w => w.label + (w.label !== w.addr ? ' (' + w.addr + ')' : '') + ': ' + fmtEvery(w.period) + ', ' + fmtNum(w.n) + ' lookups').join('\n');
  patch(box, h('div', { class: 'card d-beacons' },
    h('div', { class: 'row spread' }, h('h2', {}, 'Repeating lookups'), h('span', { class: 'muted small' }, 'Last 24 hours')),
    !rows.length ? h('p', { class: 'muted' }, 'No device is looking anything up on a steady beat.') :
      h('table', { class: 'top' }, h('tbody', {}, rows.map(x => h('tr', { title: who(x) || null },
        h('td', {}, h('button', { class: 'link mono', type: 'button', onclick: () => domainDialog(x.name, '24h') }, x.name), ' ', riskBadge(x.risk),
          h('div', { class: 'small' }, h('span', { class: 'badge' }, fmtEvery(x.period)), ' ',
            h('span', { class: 'muted' }, x.devices === 1 ? (x.who && x.who[0] ? x.who[0].label : '1 device') : x.devices + ' devices', x.blocked ? ' · blocked' : '', x.type ? ' · ' + [x.type.category, x.type.company].filter(Boolean).join(' · ') : ''))),
        h('td', { class: 'num' }, fmtNum(x.n)),
        h('td', { class: 'nowrap' }, domainButton(x.name, x.now)))))),
    h('p', { class: 'muted small' }, 'Names a device asks for on a steady beat, as analytics, telemetry and trackers often do (and also clocks and mail checks). Hover a row to see which devices.')));
}

// ---------- arranging the dashboard ----------

// DASH_CARDS are the dashboard cards a user can move, widen or hide, in
// their default order.
// Each has a default size: s(mall), m(edium), l(arge) or f(ull width).
// The defaults are paired so rows line up at every width: on wide screens
// chart + servers, three small lists, then two halves per row (the two
// long lists side by side, then the two short cards); on medium screens,
// where small cards are halves, servers pairs with top domains.
const DASH_CARDS = [
  ['tiles', 'Totals', 'f'], ['security', 'Security', 'm'], ['health', 'Health', 'm'], ['chart', 'Queries chart', 'l'], ['servers', 'Servers', 's'],
  ['domains', 'Top domains', 's'], ['blocked', 'Top blocked', 's'], ['devices', 'Devices', 's'], ['flow', 'Traffic map', 'f'],
  ['beacons', 'Repeating lookups', 'm'], ['top', 'Top blocking lists', 'm'], ['perf', 'Response times', 'm'], ['check', 'Check a domain', 'm'], ['lists', 'Lists', 'f'],
];
// DASH_OLD_SIZES are the default sizes before November 2026. Layouts saved
// back then name a card without its size when it had the default, so
// those cards keep the size they had; layouts saved since always say.
const DASH_OLD_SIZES = { perf: 's', top: 's', check: 's' };
// DASH_SIZES are the sizes as columns of 12 at each dashboard width in
// DASH_WIDTHS: wide, medium (small and medium become half, large full),
// two-up (only small cards share a row) and phone (all full).
const DASH_SIZES = { s: [4, 6, 6, 12, 'Small'], m: [6, 6, 12, 12, 'Medium'], l: [8, 12, 12, 12, 'Large'], f: [12, 12, 12, 12, 'Full width'] };
// DASH_WIDTHS are where each column of DASH_SIZES starts, in pixels of the
// dashboard's own width. Tuned so each device gets its best fit:
//   iPhone Duo folded, upright (466 wide)        phone
//   iPhone Duo folded on its side (678)          two-up
//   iPhone Duo unfolded, upright (626)           two-up, the fold in the gap
//   iPhone Duo unfolded on its side (890)        medium
//   iPad Pro 11" upright (834)                   medium
//   iPad Pro 11" on its side (1210), 13" both    wide
const DASH_WIDTHS = [920, 700, 540, 0];

// dashLayout reads a saved layout ("name", "-name" hidden, "name:m" a
// size) into the full list of cards, adding any card the layout doesn't
// name in its default place.
function dashLayout(saved) {
  const known = new Map(DASH_CARDS.map(([n, label, size]) => [n, { label, size }]));
  const out = [], seen = new Set();
  for (const e of saved || []) {
    const hidden = e.startsWith('-'), [name, flag] = e.replace(/^-/, '').split(':');
    if (!known.has(name) || seen.has(name)) continue;
    seen.add(name);
    const k = known.get(name), size = flag === 'w' ? 'f' : DASH_SIZES[flag] ? flag : DASH_OLD_SIZES[name] || k.size;
    out.push({ name, label: k.label, hidden, size, def: k.size });
  }
  DASH_CARDS.forEach(([name, label, size], i) => {
    if (seen.has(name)) return;
    // Put a new card after the card that comes before it by default.
    const prev = DASH_CARDS.slice(0, i).reverse().find(([n]) => seen.has(n));
    const at = prev ? out.findIndex(c => c.name === prev[0]) + 1 : 0;
    out.splice(at, 0, { name, label, hidden: false, size, def: size });
    seen.add(name);
  });
  return out;
}

function dashSaved(cards) {
  const def = DASH_CARDS.map(([n]) => n).join();
  if (cards.map(c => c.name).join() === def && !cards.some(c => c.hidden || c.size !== c.def)) return [];
  return cards.map(c => (c.hidden ? '-' : '') + c.name + ':' + c.size);
}

// applyDashLayout orders, sizes and hides the cards with one style sheet,
// so cards keep their place when they are redrawn.
function applyDashLayout(cards, arranging) {
  // A constructed style sheet, which the page's content security policy
  // allows where a <style> element would not be.
  if (!applyDashLayout.sheet) {
    applyDashLayout.sheet = new CSSStyleSheet();
    document.adoptedStyleSheets = [...document.adoptedStyleSheets, applyDashLayout.sheet];
  }
  const phone = DASH_WIDTHS.length - 1;
  const rule = (c, i) => { const sel = '.dash .d-' + c.name; return sel + '{order:' + (10 + i) + ';grid-column:span ' + DASH_SIZES[c.size][phone] + '}' +
    (c.hidden ? sel + (arranging ? '{opacity:.45}' : '{display:none}') : ''); };
  const spans = (k, only) => cards.filter(c => !only || only.includes(c.size)).map(c => '.dash .d-' + c.name + '{grid-column:span ' + DASH_SIZES[c.size][k] + '}').join('');
  // Narrowest first, so the widest matching width wins.
  const at = DASH_WIDTHS.slice(0, phone).reverse().map((w, j) => '@container dash (min-width:' + w + 'px){' + spans(phone - 1 - j) + '}');
  // A foldable that reports a hinge down the middle (the viewport segments
  // media query) keeps medium cards to one side of it.
  at.push('@media (horizontal-viewport-segments:2){@container dash (min-width:' + DASH_WIDTHS[phone - 1] + 'px){' + spans(1, ['m']) + '}}');
  applyDashLayout.sheet.replaceSync(cards.map(rule).join('\n') + '\n' + at.join('\n'));
  // Cards change width with the layout, so the heights held for the old
  // one no longer apply.
  const dash = document.querySelector('.dash');
  if (dash) { dash.__held = {}; dashParts(dash).forEach(el => { el.style.minHeight = ''; }); }
}

// dashArrange turns on arrange mode: each card gets a bar to move it
// (drag, or the arrow buttons), widen or hide it. Saving keeps the layout
// with the user's account, so it follows them to any browser.
function dashArrange(dash, bar, done) {
  let cards = dashLayout(ME && ME.dashboard);
  const card = (name) => dash.querySelector('.d-' + name);
  const move = (name, to) => {
    const i = cards.findIndex(c => c.name === name);
    if (to < 0 || to >= cards.length || to === i) return;
    const [c] = cards.splice(i, 1);
    cards.splice(to, 0, c);
    redraw();
  };
  const redraw = () => {
    applyDashLayout(cards, true);
    dash.querySelectorAll('.arrange-bar').forEach(b => b.remove());
    cards.forEach((c, i) => {
      const el = card(c.name);
      if (!el) return;
      el.draggable = true;
      el.dataset.card = c.name;
      el.prepend(h('div', { class: 'arrange-bar' },
        h('span', { class: 'grip', title: 'Drag to move', 'aria-hidden': 'true' }, '⠿'), h('span', { class: 'grow' }),
        h('button', { type: 'button', class: 'secondary small', title: 'Move earlier', 'aria-label': 'Move ' + c.label + ' earlier', disabled: i === 0, onclick: () => move(c.name, i - 1) }, '←'),
        h('button', { type: 'button', class: 'secondary small', title: 'Move later', 'aria-label': 'Move ' + c.label + ' later', disabled: i === cards.length - 1, onclick: () => move(c.name, i + 1) }, '→'),
        h('div', { class: 'seg small', role: 'group', 'aria-label': 'Size of ' + c.label }, Object.entries(DASH_SIZES).map(([k, v]) =>
          h('button', { type: 'button', title: v[4], 'aria-label': v[4], 'aria-pressed': String(c.size === k), onclick: () => { c.size = k; redraw(); } }, k === 'f' ? 'Full' : k.toUpperCase()))),
        h('button', { type: 'button', class: 'secondary small', onclick: () => { c.hidden = !c.hidden; redraw(); } }, c.hidden ? 'Show' : 'Hide')));
    });
  };
  // Drag a card onto another to put it there.
  let dragging = '';
  const onStart = (e) => { const el = e.target.closest && e.target.closest('[data-card]'); if (!el) return; dragging = el.dataset.card; el.classList.add('dragging'); e.dataTransfer.effectAllowed = 'move'; };
  const onOver = (e) => { if (dragging && e.target.closest('[data-card]')) e.preventDefault(); };
  const onDrop = (e) => {
    const el = e.target.closest('[data-card]');
    if (!dragging || !el) return;
    e.preventDefault();
    if (el.dataset.card !== dragging) move(dragging, cards.findIndex(c => c.name === el.dataset.card));
  };
  const onEnd = () => { dash.querySelectorAll('.dragging').forEach(x => x.classList.remove('dragging')); dragging = ''; };
  dash.addEventListener('dragstart', onStart); dash.addEventListener('dragover', onOver); dash.addEventListener('drop', onDrop); dash.addEventListener('dragend', onEnd);
  const finish = async (save) => {
    dash.removeEventListener('dragstart', onStart); dash.removeEventListener('dragover', onOver); dash.removeEventListener('drop', onDrop); dash.removeEventListener('dragend', onEnd);
    dash.querySelectorAll('.arrange-bar').forEach(b => b.remove());
    dash.querySelectorAll('[data-card]').forEach(el => { el.draggable = false; delete el.dataset.card; });
    dash.classList.remove('arranging');
    if (save) {
      const layout = dashSaved(cards);
      try { await api('PUT', '/auth/dashboard', { layout }); if (ME) ME.dashboard = layout; toast('Dashboard layout saved'); } catch (e) { toast(e.message, 'err'); }
    }
    applyDashLayout(dashLayout(ME && ME.dashboard), false);
    bar.replaceChildren();
    done();
  };
  dash.classList.add('arranging');
  fill(bar, h('div', { class: 'msg info arrange-head' },
    h('span', {}, 'Drag the cards, or use the arrows, to put them in the order you like. Hidden cards stay here, faded, so you can bring them back.'),
    h('span', { class: 'grow' }),
    h('button', { type: 'button', class: 'secondary', onclick: () => { cards = dashLayout([]); redraw(); } }, 'Back to default'),
    h('button', { type: 'button', class: 'secondary', onclick: () => finish(false) }, 'Cancel'),
    h('button', { type: 'button', onclick: () => finish(true) }, 'Done')));
  redraw();
}

async function dashboard(main) {
  const body = h('div');
  const devBox = h('div');
  const chartBox = h('div');
  const flowBox = h('div');
  const secBox = h('div');
  const extraBox = h('div');
  const beaconBox = h('div');
  const ver = h('p', { class: 'muted small d-ver' });
  // The period applies to the tiles, chart and top lists, like the time
  // picker at the top of a cloud DNS console.
  const range = DASH_RANGES.includes(hashParams().get('range')) ? hashParams().get('range') : '24h';
  const status = h('span', { class: 'pill' }, h('span', { class: 'dot' }), 'Checking…');
  const pauseBtn = h('span');
  const pauseBox = h('div');
  const arrangeBar = h('div', { class: 'd-arrange' });
  let arranging = false;
  const arrangeBtn = h('button', { type: 'button', class: 'secondary', title: 'Move, widen or hide cards', onclick: () => {
    if (arranging) return;
    arranging = true; arrangeBtn.disabled = true;
    dashArrange(dash, arrangeBar, () => { arranging = false; arrangeBtn.disabled = false; });
  } }, 'Arrange');
  const head = h('div', { class: 'page-head' }, h('h1', {}, 'Dashboard'), status, pauseBtn, h('span', { class: 'grow' }), arrangeBtn,
    can('dashboard.view') ? rangeSeg(DASH_RANGES, range, (k) => {
      history.replaceState(null, '', '#/' + (k === '24h' ? '' : '?range=' + k));
      shownHash = location.hash;
      route();
    }) : null);
  const dash = h('div', { class: 'dash' }, arrangeBar, pauseBox, body, secBox, chartBox, flowBox, extraBox, devBox, beaconBox, checkDomainCard(), ver);
  const layout = dashLayout(ME && ME.dashboard);
  applyDashLayout(layout, false);
  fill(main, head, dash);
  const full = can('dashboard.view');
  dashSkeletons(dash, [[body, ['d-note', 'd-tiles', 'd-servers', 'd-health', 'd-lists']], [devBox, ['d-devices']],
    ...(full ? [[secBox, ['d-security']], [chartBox, ['d-chart']], [flowBox, ['d-flow']], [extraBox, ['d-domains', 'd-blocked', 'd-perf', 'd-top']], [beaconBox, ['d-beacons']]] : [])], layout);
  dashRestoreScroll();
  const pause = pauseControl(pauseBtn, pauseBox, () => load());

  // The tiles and upstream counts come from the saved query history (the
  // chosen period, every node) so they survive restarts and updates; the
  // counters since start are only used when history is off.
  const hist = { sum: null, perf: null, at: 0 };
  const loadHist = async () => {
    if (!can('dashboard.view')) return;
    const [sum, perf] = await Promise.all([api('GET', '/analytics/summary?range=' + range).catch(() => null), api('GET', '/analytics/performance?range=' + range).catch(() => null)]);
    hist.sum = sum && (sum.stats || sum.detail) ? sum : null;
    hist.perf = perf && (perf.stats || perf.detail) ? perf : null;
    hist.at = Date.now();
  };
  const load = async () => {
    let s;
    if (Date.now() - hist.at > 60000) await loadHist();
    let pz;
    try { [s, pz] = await Promise.all([api('GET', '/status'), api('GET', '/pause').catch(() => null)]); } catch (e) { if (!body.querySelector('.card:not(.skel)')) steady(() => fill(body, msg('err', e.message))); return; }
    pause.show(pz, s);
    const q = s.queries || {};
    let total = ['upstream', 'cached', 'stale', 'blocked', 'local', 'error'].reduce((a, k) => a + (q[k] || 0), 0);
    let blocked = q.blocked || 0, cached = (q.cached || 0) + (q.stale || 0), local = q.local || 0;
    const fromHist = !!hist.sum;
    if (fromHist) {
      const c = hist.sum.counts;
      total = c.total; blocked = c.blocked; cached = c.cached; local = c.local || 0;
    }
    // Blocked lookups and local names never need the cache, so the hit
    // rate counts only the lookups that could have come from it.
    const cacheable = Math.max(0, total - blocked - local);
    const pct = (n) => (total ? (100 * n / total).toFixed(1) + '%' : '—');
    // Upstream tries and failures over the same 24 hours, on this server.
    const upHist = new Map();
    if (hist.perf) {
      const self = s.cluster && s.cluster.name;
      for (const u of hist.perf.view.upstreams) if (!self || u.node === self || hist.perf.view.upstreams.every(x => x.node !== self)) {
        const cur = upHist.get(u.server) || { tries: 0, failed: 0 };
        cur.tries += u.tries; cur.failed += u.errors + u.timeouts;
        upHist.set(u.server, cur);
      }
    }
    // Each tile opens the page with the detail behind it, and shows its
    // trend over the period when history is on.
    const series = fromHist ? hist.sum.series || [] : [];
    const rq = range === '24h' ? '' : 'range=' + range;
    const tile = (label, value, sub, href, values, title) => h(href ? 'a' : 'div', { class: 'tile', href, title },
      h('div', { class: 'label' }, label), h('div', { class: 'value' }, value), sub ? h('div', { class: 'sub muted' }, sub) : null,
      values && values.length > 1 ? sparkline(values) : null);
    const health = [];
    health.push(h('p', {}, 'Lookups: ', h('b', {}, { forward: 'forwarding', recursive: 'full recursion', tunnel: 'recursion through a VPN' }[s.upstream_mode] || s.upstream_mode)));
    if (s.unbound) health.push(h('p', {}, h('span', { class: 'dot ' + (s.unbound.ready ? 'ok' : 'bad') }), 'Unbound ', s.unbound.ready ? 'running' : 'not answering', s.unbound.restarts ? ' (restarted ' + s.unbound.restarts + '×)' : ''));
    if (s.tunnel) health.push(h('p', {}, h('span', { class: 'dot ' + (s.tunnel.up ? 'ok' : 'bad') }), 'VPN tunnel ', s.tunnel.up ? 'up' : 'down', s.tunnel.detail ? ' — ' + s.tunnel.detail : ''));
    if (s.filter && !s.filter.ready) health.push(msg('warn', 'Blocklists are still loading.'));
    if (s.cluster && s.cluster.nodes > 1) {
      health.push(h('p', {}, h('span', { class: 'dot ' + (s.cluster.healthy ? 'ok' : 'bad') }), 'Cluster: ', s.cluster.nodes + ' nodes, ',
        s.cluster.healthy ? s.cluster.leader + ' leading' : 'no leader, changes paused', ' ',
        can('cluster.manage') ? h('a', { href: '#/cluster' }, 'Details') : null));
    }
    const upName = upstreamLabel;
    const bad = (s.cluster && s.cluster.nodes > 1 && !s.cluster.healthy) || (s.unbound && !s.unbound.ready) || (s.tunnel && !s.tunnel.up);
    const loading = s.filter && !s.filter.ready;
    const off = pz && pz.filtering_enabled === false;
    const paused = pz && pz.paused ? (pz.pauses.some(p => p.node === '*') ? 'Filtering paused' : 'Paused on ' + pz.pauses.map(p => p.node_name).join(', ')) : '';
    status.className = 'pill ' + (bad ? 'bad' : loading || paused || off ? 'warn' : 'ok');
    fill(status, h('span', { class: 'dot' }), bad ? 'Needs attention' : paused || (off ? 'Filtering is off' : loading ? 'Loading lists' : 'Protecting your network'));
    patch(body,
      total === 0 ? h('div', { class: 'card highlight d-wait' }, h('h2', {}, 'Waiting for your first device'), routerHelp()) : null,
      h('p', { class: 'muted small d-note' }, fromHist ? [RANGES[range], hist.sum.nodes && hist.sum.nodes.length > 1 ? ', all servers' : '', '. DNServ started ', (s.uptime_seconds || 0) < 60 ? 'just now' : fmtDur(s.uptime_seconds) + ' ago', '.']
        : ['Counting since DNServ started ', (s.uptime_seconds || 0) < 60 ? 'just now' : fmtDur(s.uptime_seconds) + ' ago', '. Turn on query history to keep counts across restarts.']),
      h('div', { class: 'grid d-tiles' },
        tile('Queries', fmtNum(total), fromHist ? fmtNum(hist.sum.devices || 0) + ' devices' : null,
          can('querylog.view') ? '#/queries' + (rq ? '?' + rq : '') : null, series.map(p => p.total)),
        tile('Blocked', total ? fmtNum(blocked) : '0', total ? pct(blocked) + ' of queries' : null,
          can('querylog.view') ? '#/queries?result=blocked' + (rq ? '&' + rq : '') : null, series.map(p => p.blocked)),
        tile('Answered from cache', cacheable ? fmtPct(cached / cacheable) : '—', total ? [fmtNum(cached), ' of ', fmtNum(cacheable), ' allowed lookups'] : null,
          can('dashboard.view') ? '#/performance' + (rq ? '?' + rq : '') : null, series.map(p => { const n = p.total - (p.blocked || 0) - (p.local || 0); return n > 0 ? p.cached / n : 0; }),
          'Allowed lookups only: blocked ones and local names never need the cache. Counting every query, ' + pct(cached) + ' came from the cache.'),
        tile('Blocking rules', fmtNum(s.filter ? s.filter.rules : 0), s.filter && s.filter.lists ? s.filter.lists.filter(l => !l.allowlist).length + ' lists' : null,
          can('lists.manage') ? '#/blocklists' : can('rules.edit') ? '#/rules' : null)),
      fromHist ? serversCard(hist.sum, s) : null,
      h('div', { class: 'card d-health' }, h('h2', {}, 'Health'), health,
        (s.upstreams && s.upstreams.length) ? h('div', { class: 'scroll' }, h('table', {},
          h('thead', {}, h('tr', {}, h('th', {}, 'Resolver'), h('th', {}, 'Latency'), h('th', {}, 'Queries'), h('th', {}, 'Failures'))),
          h('tbody', {}, s.upstreams.map(u => {
            const hu = hist.perf ? (upHist.get(u.server) || { tries: 0, failed: 0 }) : null;
            return h('tr', {}, h('td', { title: u.server }, upName(u.server)), h('td', {}, u.latency_ms ? u.latency_ms.toFixed(1) + ' ms' : '—'),
              h('td', {}, fmtNum(hu ? hu.tries : u.queries)), h('td', {}, fmtNum(hu ? hu.failed : u.failures)));
          })))) : null),
      (s.filter && s.filter.lists && s.filter.lists.length) ? h('div', { class: 'card d-lists' }, h('div', { class: 'row spread' }, h('h2', {}, 'Lists'), h('div', { class: 'row' }, clearCacheButton(), updateListsButton())), h('div', { class: 'scroll' }, h('table', {},
        h('thead', {}, h('tr', {}, h('th', {}, 'List'), h('th', {}, 'Rules'), h('th', { title: 'When this server last downloaded the list' }, 'Downloaded'), h('th', { title: 'When the list’s owner last changed it' }, 'Last changed'), h('th', {}, 'Status'))),
        h('tbody', {}, s.filter.lists.map(l => h('tr', {}, h('td', {}, l.name, l.allowlist ? ' (allow)' : ''), h('td', {}, fmtNum(l.rules)), h('td', { class: 'nowrap' }, ago(l.updated)), listChangedCell(l),
          h('td', {}, l.error ? h('span', { class: 'badge bad', title: l.error }, l.rules ? 'update failed, using saved copy' : 'download failed') : h('span', { class: 'badge ok' }, 'ok')))))))) : null,
    );
    ver.textContent = 'DNServ ' + s.version;
  };
  // The devices card shows the busiest devices over the period, or the
  // ones most active in the last 15 minutes.
  let devView = 'top';
  try { devView = localStorage.getItem('dash-devices') === 'now' ? 'now' : 'top'; } catch (_) { /* default */ }
  const loadDevices = async () => {
    let ds;
    try { ds = await api('GET', '/devices'); } catch (_) { return; }
    const seen = ds.filter(d => d.queries > 0);
    const history = can('querylog.view') && can('dashboard.view');
    if (!seen.length && !history) { patch(devBox); return; }
    const more = seen.length > 5 || can('devices.manage') ? h('p', { class: 'small mt-s' }, h('a', { href: '#/devices' }, seen.length > 5 ? 'All ' + seen.length + ' devices' : 'Name your devices')) : null;
    if (!history) {
      patch(devBox, h('div', { class: 'card d-devices' },
        h('h2', {}, 'Devices ', h('span', { class: 'muted small' }, seen.length + ' seen')), deviceTable(seen.slice(0, 5), { compact: true }), more));
      return;
    }
    const r = devView === 'now' ? '15m' : range;
    let top;
    try { top = await api('GET', '/analytics/top?by=clients&limit=6&range=' + r); } catch (_) { return; }
    const rows = top.rows || [];
    if (!rows.length && !seen.length && devView === 'top') { patch(devBox); return; }
    const pick = (v) => { devView = v; try { localStorage.setItem('dash-devices', v); } catch (_) { /* per viewer only */ } loadDevices(); };
    patch(devBox, h('div', { class: 'card d-devices' },
      h('div', { class: 'row spread' }, h('h2', {}, 'Devices'),
        h('div', { class: 'seg small', role: 'group', 'aria-label': 'Devices to show' },
          h('button', { type: 'button', 'aria-pressed': String(devView === 'top'), onclick: () => pick('top') }, 'Most lookups'),
          h('button', { type: 'button', 'aria-pressed': String(devView === 'now'), onclick: () => pick('now') }, 'Active now'))),
      !rows.length ? h('p', { class: 'muted' }, devView === 'now' ? 'No lookups in the last 15 minutes.' : 'Nothing yet.') :
        h('table', { class: 'top' }, h('tbody', {}, rows.map(d => h('tr', {},
          h('td', {}, h('a', { href: '#/queries?client=' + encodeURIComponent(d.device || d.key) + (devView === 'now' ? '' : (range === '24h' ? '' : '&range=' + range)) }, d.label || d.addrs[0]),
            d.label ? h('div', { class: 'muted small' }, d.addrs.join(', ')) : null, bar(d.total, rows[0].total)),
          h('td', { class: 'num' }, fmtNum(d.total), h('div', { class: 'muted small' }, d.blocked ? fmtNum(d.blocked) + ' blocked' : 'none blocked')))))),
      h('p', { class: 'muted small' }, devView === 'now' ? 'Lookups in the last 15 minutes, every server.' : RANGES[range] + ', every server.'),
      more));
  };
  // The security overview feeds both its card and the chart's risk dots.
  const security = () => (can('dashboard.view') ? api('GET', '/analytics/security?range=' + range).catch(() => null) : Promise.resolve(null));
  const charts = () => { const p = security(); p.then(sec => securityCard(secBox, range, sec, charts)); return dashboardChart(chartBox, range, p); };
  const extras = () => (can('dashboard.view') ? Promise.all([dashboardExtras(extraBox, range), dashboardFlow(flowBox, range), beaconsCard(beaconBox)]) : null);
  await Promise.all([load(), loadDevices(), charts(), extras()]);
  // A card whose data couldn't be loaded gives up its placeholder.
  steady(() => dash.querySelectorAll('.skel').forEach(el => el.remove()));
  dash.__ready = true;
  let tick = 0;
  timer = setInterval(() => {
    // Nothing redraws while the cards are being arranged.
    if (document.hidden || arranging) return;
    load();
    if (++tick % 3 === 0) loadDevices();
    if (tick % 12 === 0) { charts(); extras(); }
  }, 5000);
}

// ---------- pause filtering ----------

const PAUSE_LABELS = { 1: '1 minute', 5: '5 minutes', 15: '15 minutes', 30: '30 minutes', 60: '1 hour', 0: 'Until I turn it back on' };

// fmtLeft is a countdown: 4:05, or 1:02:05 past an hour.
function fmtLeft(sec) {
  sec = Math.max(0, Math.ceil(sec));
  const hr = Math.floor(sec / 3600), m = Math.floor(sec / 60) % 60, s = sec % 60;
  const pad = (n) => String(n).padStart(2, '0');
  return hr ? hr + ':' + pad(m) + ':' + pad(s) : m + ':' + pad(s);
}

// pauseControl puts the Pause filtering button in the page head and a
// banner for each pause in force, with a live countdown and a button to
// turn filtering back on. reload refreshes the dashboard after a change.
function pauseControl(btnSlot, box, reload) {
  let state = null;
  // Countdowns run off the server's remaining time, so a wrong clock on
  // this computer doesn't matter.
  let ends = [];
  let tick = null;
  const stop = () => { if (tick) { clearInterval(tick); tick = null; } };

  const change = async (method, path, body, note) => {
    try {
      const v = await api(method, path, body);
      show(v);
      toast(note);
      reload();
    } catch (e) { toast(e.message, 'err'); }
  };

  const openMenu = () => {
    const nodes = state.nodes || [];
    let where = '*';
    const whereSeg = nodes.length > 1 ? h('div', { class: 'seg wrap', role: 'group', 'aria-label': 'Which servers' },
      [{ id: '*', name: 'All servers' }].concat(nodes).map(n => h('button', { type: 'button', 'aria-pressed': String(n.id === where), onclick: (ev) => {
        where = n.id;
        whereSeg.querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', String(b === ev.currentTarget)));
      } }, n.name, n.self ? h('span', { class: 'muted small' }, ' (this one)') : null))) : null;
    const schedBox = h('input', { type: 'checkbox' });
    const d = dialog('Pause filtering', [
      h('p', { class: 'muted' }, 'Devices get real answers for everything, ads and trackers included, until the pause ends. Local names keep working.'
        + (state.has_schedules ? ' Group schedules running now, like bedtime, keep blocking.' : '')),
      state.has_schedules && state.can_pause_schedules ? h('label', { class: 'inline' }, schedBox, 'Pause group schedules too') : null,
      whereSeg ? [h('p', { class: 'small b' }, 'Where'), whereSeg,
        h('p', { class: 'muted small' }, 'Pausing one server only helps devices that use it. Most devices switch between your two DNS servers on their own.')] : null,
      h('p', { class: 'small b' }, 'For how long'),
      h('div', { class: 'pause-opts' }, (state.options || [1, 5, 15, 30, 60, 0]).map(m => h('button', { type: 'button', class: m === 0 ? 'wide' : null, onclick: async () => {
        d.close();
        const name = where === '*' ? '' : nodes.find(n => n.id === where).name;
        const sched = schedBox.checked;
        await change('POST', '/pause', { minutes: m, node: where, schedules: sched }, 'Filtering' + (sched ? ' and schedules' : '') + ' paused' + (name ? ' on ' + name : nodes.length > 1 ? ' on all servers' : '') + (m ? ' for ' + PAUSE_LABELS[m] : ' until you turn it back on') + '.');
      } }, PAUSE_LABELS[m] || m + ' minutes'))),
      h('div', { class: 'actions' }, h('button', { type: 'button', onclick: () => d.close() }, 'Cancel')),
    ]);
  };

  const render = () => {
    const now = Date.now();
    for (const e of ends) {
      if (!e.at) continue;
      const left = (e.at - now) / 1000;
      if (left <= 0) { stop(); reload(); return; }
      e.el.textContent = fmtLeft(left);
    }
  };

  function show(v) {
    state = v;
    stop();
    ends = [];
    if (!v) { fill(btnSlot); fill(box); return; }
    const many = (v.nodes || []).length > 1;
    const allPaused = v.pauses.some(p => p.node === '*');
    fill(btnSlot, v.can_pause && v.filtering_enabled && !allPaused
      ? h('button', { type: 'button', class: 'small pause-btn', onclick: openMenu }, h('span', { class: 'pause-ico', 'aria-hidden': 'true' }), v.paused ? 'Pause more' : 'Pause filtering')
      : null);
    if (!v.paused) { fill(box); return; }
    fill(box, h('div', { class: 'card d-pause', role: 'status' }, v.pauses.map(p => {
      const left = h('b', { class: 'count' });
      if (!p.indefinite) ends.push({ el: left, at: Date.now() + p.remaining_seconds * 1000 });
      const where = p.node === '*' ? (many ? ' on all servers' : '') : ' on ' + p.node_name;
      return h('div', { class: 'pause-row' },
        h('span', { class: 'pause-ico big', 'aria-hidden': 'true' }),
        h('div', { class: 'grow' },
          h('div', { class: 'b' }, (p.schedules ? 'Filtering and schedules are paused' : 'Filtering is paused') + where),
          !p.schedules && v.has_schedules ? h('div', { class: 'muted small' }, 'Group schedules still apply.') : null,
          h('div', { class: 'muted small' }, p.indefinite ? 'Until someone turns it back on' : ['Back on in ', left, ' at ', new Date(Date.now() + p.remaining_seconds * 1000).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })],
            ' · paused by ', p.by, ' ', ago(p.since))),
        v.can_pause ? h('button', { type: 'button', class: 'primary', onclick: () => change('DELETE', '/pause' + (p.node === '*' ? '' : '?node=' + encodeURIComponent(p.node)), undefined, 'Filtering is back on' + (p.node === '*' ? '' : ' on ' + p.node_name) + '.') },
          v.pauses.length > 1 && p.node === '*' ? 'Turn back on everywhere' : 'Turn filtering back on') : null);
    })));
    render();
    if (ends.length) {
      tick = setInterval(() => { if (!box.isConnected) { stop(); return; } render(); }, 1000);
    }
  }
  return { show };
}

// updateListsButton downloads every list again now, instead of waiting
// for the daily refresh.
function updateListsButton() {
  if (!can('lists.manage')) return null;
  return h('button', { type: 'button', class: 'small', onclick: async (ev) => {
    // The button on the page: a dashboard refresh may have drawn this one
    // in its place.
    const b = ev.currentTarget;
    b.disabled = true;
    try {
      await api('POST', '/lists/update');
      toast('Downloading the lists again. The new rules apply as soon as they are in, usually within a minute.');
    } catch (e) { toast(e.message, 'err'); }
    setTimeout(() => { b.disabled = false; }, 10000);
  } }, 'Update lists now');
}

// clearCacheButton empties the answer cache on every server, so the next
// question for each name goes upstream again.
function clearCacheButton() {
  if (!can('lists.manage')) return null;
  return h('button', { type: 'button', class: 'small', onclick: async (ev) => {
    // The button on the page: a dashboard refresh may have drawn this one
    // in its place.
    const b = ev.currentTarget;
    b.disabled = true;
    try {
      const r = await api('POST', '/cache/clear');
      const ok = r.servers.filter(x => !x.error), bad = r.servers.filter(x => x.error);
      toast('Cache cleared: ' + ok.map(x => x.server + ' (' + x.entries.toLocaleString() + ' answers)').join(', ') +
        (bad.length ? '. Couldn\'t reach ' + bad.map(x => x.server).join(', ') + '.' : '.'), bad.length ? 'err' : undefined);
    } catch (e) { toast(e.message, 'err'); }
    setTimeout(() => { b.disabled = false; }, 3000);
  } }, 'Clear cache');return b;
}

// clearHistoryButton deletes performance stats ("performance") or all
// query history ("history") on every server, after asking. Admins only.
function clearHistoryButton(what, label, question, after) {
  if (!isAdmin()) return null;
  const b = h('button', { type: 'button', class: 'small', onclick: async () => {
    if (!await ask(question, label)) return;
    b.disabled = true;
    try {
      const r = await api('POST', '/analytics/clear', { what });
      const ok = r.servers.filter(x => !x.error), bad = r.servers.filter(x => x.error);
      toast((ok.length ? 'Cleared on ' + ok.map(x => x.server).join(', ') + '.' : 'Nothing was cleared.') +
        (bad.length ? ' Couldn\'t clear ' + bad.map(x => x.server + ' (' + x.error + ')').join(', ') + '.' : ''), bad.length ? 'err' : undefined);
      if (after) after();
    } catch (e) { toast(e.message, 'err'); }
    b.disabled = false;
  } }, label);
  return b;
}

// ---------- check a domain ----------

function checkDomainCard() {
  const edit = can('domains.allowblock');
  return h('div', { class: 'card d-check' },
    h('h2', {}, edit ? 'Check, block or allow a domain' : 'Check a domain'),
    form({}, [
      h('div', { class: 'row' },
        h('input', { name: 'domain', type: 'text', placeholder: 'ads.example.com', required: true, 'aria-label': 'Domain', spellcheck: 'false' }),
        h('button', { type: 'submit', value: 'check' }, 'Check'),
        edit ? [h('button', { type: 'submit', value: 'block' }, 'Block'),
          h('button', { type: 'submit', value: 'allow' }, 'Allow'),
          h('button', { type: 'submit', value: 'clear' }, 'Remove rule')] : null),
      edit ? h('p', { class: 'muted small' }, 'Block and Allow cover the domain and all its subdomains. Allow always wins over blocklists. Remove rule undoes either.') : null,
    ], async (f, btn) => {
      const action = btn ? btn.value : 'check';
      const d = val(f, 'domain').trim();
      if (action !== 'check') {
        await api('POST', '/domains', { domain: d, action });
        return { block: 'Blocked ', allow: 'Allowed ', clear: 'Removed your rule for ' }[action] + d + '.';
      }
      const r = await api('GET', '/domains/check?name=' + encodeURIComponent(d));
      const why = r.rule ? [' by ', h('code', {}, r.rule), ' from ', r.custom ? 'your custom rules' : r.list] : [];
      const out = msg(r.blocked && !r.allowed ? 'warn' : 'ok', '');
      fill(out, h('b', {}, r.name), r.allowed ? [' is allowed', why, '.'] : r.blocked ? [' is blocked', why, '.'] : ' is not blocked.');
      return out;
    }));
}

// ---------- devices ----------

// deviceLabel is the friendliest name we have for a device.
function deviceLabel(d) { return d.name || d.hostname || (d.addrs || [])[0] || ''; }
// deviceAddrs lists where a device is: its addresses, the ones it was
// recently seen at with its encrypted DNS ID, and the IDs.
function deviceAddrs(d) {
  const macs = (d.macs || []).length ? d.macs : d.mac ? [d.mac] : [];
  return [...(d.addrs || []), ...(d.seen_addrs || []), ...(d.client_ids || []).map(i => 'ID ' + i), ...macs.map(m => 'MAC ' + m)].join(', ');
}
// deviceKey is what links to a device's activity: its id when named,
// else its hardware address or address.
function deviceKey(d) { return d.id || d.mac || (d.addrs || [])[0]; }

function deviceTable(list, opts) {
  opts = opts || {};
  const manage = !opts.compact && can('devices.manage');
  return h('div', { class: 'scroll' }, h('table', {},
    h('thead', {}, h('tr', {}, h('th', {}, 'Device'), opts.groups ? h('th', {}, 'Group') : null, h('th', {}, 'Last seen'), h('th', {}, 'Queries'), h('th', {}, 'Blocked'), opts.compact ? null : h('th', {}))),
    h('tbody', {}, list.map(d => h('tr', {},
      h('td', {}, h('div', {}, can('querylog.view') ? h('a', { href: '#/queries?client=' + encodeURIComponent(deviceKey(d)) }, deviceLabel(d)) : deviceLabel(d)),
        deviceLabel(d) !== deviceAddrs(d) ? h('div', { class: 'muted small' }, d.name && d.hostname ? d.hostname + ' · ' : '', deviceAddrs(d)) : null),
      opts.groups ? h('td', {}, d.group && opts.groups[d.group] ? opts.groups[d.group] : h('span', { class: 'muted' }, 'Everyone')) : null,
      h('td', { class: 'nowrap' }, d.last_seen ? ago(d.last_seen) : 'not yet'),
      h('td', {}, fmtNum(d.queries)),
      h('td', {}, d.queries ? fmtNum(d.blocked) + ' (' + (100 * d.blocked / d.queries).toFixed(0) + '%)' : '—'),
      opts.compact ? null : h('td', { class: 'nowrap' },
        can('dashboard.view') && can('querylog.view') ? h('a', { href: '#/traffic?device=' + encodeURIComponent(deviceKey(d)), class: 'link-act' }, 'Traffic map') : null,
        manage ? h('button', { class: 'link', onclick: () => editDevice(d, opts.groupList || [], opts.macs) }, d.id ? 'Rename' : 'Name it') : null,
        manage && d.id ? h('button', { class: 'link danger', onclick: async () => {
          if (!(await ask('Forget the name "' + d.name + '"?', 'Forget name'))) return;
          try { await api('DELETE', '/devices/' + d.id); route(); } catch (e) { toast(e.message, 'err'); }
        } }, 'Forget name') : null))))));
}

function editDevice(d, groups, macsOn) {
  // The device's own encrypted DNS addresses: they carry its ID, so its
  // group follows it on any network address (Wi-Fi with private
  // addresses, a changing lease, mobile data with allowed networks).
  const host = location.hostname;
  const idHelp = h('div', { class: 'muted small' });
  const showIDs = () => {
    const id = ((dlg && dlg.querySelector('#dids') ? dlg.querySelector('#dids').value : (d.client_ids || []).join(',')).split(/[\s,]+/).filter(Boolean)[0] || '').toLowerCase();
    fill(idHelp, 'Letters, digits and hyphens. Set the device to use ', id ? [h('code', {}, 'https://' + host + '/dns-query/' + id), ' (DNS over HTTPS: iPhone and Mac profiles, browsers, Windows) or ',
      h('code', {}, id + '.' + host), ' (DNS over TLS or QUIC, which needs a certificate that covers that name)'] : 'its own encrypted DNS address, shown here once you type an ID',
      '. Its group then follows it whatever address it has.');
  };
  let dlg = null;
  showIDs();
  dlg = dialog(d.id ? 'Edit device' : 'Name this device', form({}, [
    h('label', { for: 'dname' }, 'Name'),
    h('input', { id: 'dname', name: 'name', type: 'text', value: d.name || d.hostname || '', required: true, maxlength: 64, autofocus: true }),
    h('label', { for: 'daddrs' }, 'Addresses (one per line)'),
    h('textarea', { id: 'daddrs', name: 'addrs', spellcheck: 'false', class: 'short' }, (d.addrs || []).join('\n')),
    macsOn || (d.macs || []).length ? [
      h('label', { for: 'dmacs' }, 'Hardware (MAC) addresses'),
      h('textarea', { id: 'dmacs', name: 'macs', spellcheck: 'false', class: 'short', placeholder: 'aa:bb:cc:dd:ee:ff' }, ((d.macs || []).length ? d.macs : !d.id && d.mac ? [d.mac] : []).join('\n')),
      d.id && !(d.macs || []).length && d.mac ? h('p', { class: 'muted small' }, 'Seen now at ', h('code', {}, d.mac), '. ',
        h('button', { type: 'button', class: 'link', onclick: () => { dlg.querySelector('#dmacs').value = d.mac; } }, 'Use it')) : null,
      h('p', { class: 'muted small' }, 'With a hardware address the device keeps its name, group and history whatever IP address it gets. Addresses above are only used when its hardware address isn\u2019t known.',
        (d.private_mac || (d.mac && /^.[26ae]/i.test(d.mac))) ? ' This one is a private address the device made up for your network: it stays the same unless you reset the device\u2019s network settings or turn that off.' : '')]
      : h('p', { class: 'muted small' }, 'Give the device a fixed address in your router (a DHCP reservation) so the name stays right, give it an encrypted DNS ID below, or let DNServ tell devices apart by hardware address (on this page).'),
    h('label', { for: 'dids' }, 'Encrypted DNS ID (optional)'),
    h('input', { id: 'dids', name: 'ids', type: 'text', value: (d.client_ids || []).join(', '), placeholder: 'kids-ipad', spellcheck: 'false', autocapitalize: 'off' }),
    idHelp,
    groups.length ? [h('label', { for: 'dgroup' }, 'Group'),
      h('select', { id: 'dgroup', name: 'group' }, h('option', { value: '' }, 'Everyone (household settings)'),
        groups.map(g => h('option', { value: g.id, selected: d.group === g.id }, g.name)))] : null,
    h('div', { class: 'actions' },
      h('button', { class: 'primary', type: 'submit' }, 'Save'),
      h('button', { type: 'button', onclick: () => dlg.close() }, 'Cancel')),
  ], async (f) => {
    const body = { name: val(f, 'name').trim(), addrs: lines(val(f, 'addrs')), client_ids: val(f, 'ids').split(/[\s,]+/).filter(Boolean) };
    if (f.elements.macs) body.macs = val(f, 'macs').split(/[\s,]+/).filter(Boolean);
    if (f.elements.group) body.group = val(f, 'group');
    if (d.id) await api('PUT', '/devices/' + d.id, body);
    else await api('POST', '/devices', body);
    dlg.close();
    route();
  }));
  dlg.querySelector('#dids').addEventListener('input', showIDs);
  const first = dlg.querySelector('#dname');
  if (first) { first.focus(); first.select(); }
}

let deviceSearch = ''; // kept while you rename devices, which redraws the page

async function devices(main) {
  page(main, 'Devices & groups', h('p', { class: 'muted' }, 'Loading…'));
  let list, gs, settingsHint = null;
  let macs = null;
  try { [list, gs, macs] = await Promise.all([api('GET', '/devices'), api('GET', '/groups'), api('GET', '/devices/macs').catch(() => null)]); } catch (e) { return page(main, 'Devices & groups', msg('err', e.message)); }
  const groups = gs.groups;
  if (!list.length && !groups.length) {
    return page(main, 'Devices & groups', h('div', { class: 'card highlight' }, h('h2', {}, 'No devices yet'), routerHelp()));
  }
  if (list.some(d => !d.name) && !list.some(d => d.hostname) && can('network.manage')) {
    settingsHint = msg('warn', '');
    fill(settingsHint, 'Devices show as numbers because DNServ doesn’t know your router. Add your router’s address under ', h('a', { href: '#/names?card=router' }, 'Local names → Names from your router'), ' to see their names.');
  }
  const gnames = {};
  groups.forEach(g => { gnames[g.id] = g.name; });
  const tableOpts = { groups: groups.length ? gnames : null, groupList: groups, macs: !!(macs && macs.on) };
  const tableBox = h('div', {});
  const count = h('span', { class: 'muted small', 'aria-live': 'polite' });
  const search = h('input', { type: 'search', class: 'dev-search', 'aria-label': 'Search devices', placeholder: 'Search by name, address or group',
    spellcheck: 'false', autocomplete: 'off', value: deviceSearch });
  const draw = () => {
    deviceSearch = search.value;
    const q = search.value.trim();
    const shown = q ? list.map(d => ({ d, s: fuzzyFind(q, [d.name, d.hostname, ...(d.addrs || []), ...(d.seen_addrs || []), ...(d.client_ids || []), ...(d.macs || []), d.mac, d.group && gnames[d.group], d.id ? null : 'unnamed']) }))
      .filter(x => x.s >= 0).sort((a, b) => b.s - a.s).map(x => x.d) : list;
    count.textContent = q ? shown.length + ' of ' + plural(list.length, 'device', 'devices') : plural(list.length, 'device', 'devices');
    tableBox.replaceChildren(shown.length ? deviceTable(shown, tableOpts)
      : h('p', { class: 'muted' }, 'No device matches “' + q + '”. Try part of a name or an address, such as 192.168.1.'));
  };
  search.addEventListener('input', draw);
  search.addEventListener('keydown', (ev) => { if (ev.key === 'Escape' && search.value) { ev.preventDefault(); search.value = ''; draw(); } });
  draw();
  page(main, 'Devices & groups',
    h('p', { class: 'muted' }, 'Every device that has used DNServ since it started, most recent first.'),
    settingsHint,
    h('div', { class: 'card' }, h('div', { class: 'row spread dev-search-row' }, search, count), tableBox),
    groupsCard(groups, list, gs),
    macs ? macCard(macs, list) : null);
  if (deviceSearch) search.focus();
}

// MAC_SNIPPET adds the hardware address helper by hand, for servers
// without the updater (which otherwise starts it). It shares the table
// with DNServ through the dnserv-updater volume, which installs made from
// a GUI or without the updater don't have yet, so it says where that goes.
const MAC_SNIPPET = `  # 1. Under services: (use the same image as your dnserv service)
  # Lets DNServ tell devices apart by hardware (MAC) address.
  dnserv-neighbors:
    image: ghcr.io/prezmc/dnserv:stable
    container_name: dnserv-neighbors
    restart: unless-stopped
    command: ["-neighbors"]
    network_mode: host     # to read this server's neighbor (ARP) table
    user: "0:0"            # owner of the shared volume; no capabilities
    cap_drop: [ALL]
    read_only: true
    security_opt: ["no-new-privileges:true"]
    healthcheck:
      disable: true
    volumes:
      - dnserv-updater:/run/dnserv-updater

  # 2. In the dnserv service's volumes: (skip if it's already there)
      - dnserv-updater:/run/dnserv-updater

# 3. At the end of the file, not indented: (skip if it's already there)
volumes:
  dnserv-updater:`;

// macCard turns identifying devices by hardware address on or off, and
// shows the helper on each server.
function macCard(m, list) {
  const admin = isAdmin();
  const set = async (on) => {
    try {
      await api('PATCH', '/settings', { device_macs: on });
      toast(on ? 'Turned on. Each server starts its helper within a minute.' : 'Turned off. Devices are told apart by IP address again; saved hardware addresses are kept.');
      setTimeout(route, on ? 4000 : 0);
    } catch (e) { toast(e.message, 'err'); }
  };
  const servers = m.servers || [];
  const anyManual = servers.some(s => !s.unreachable && !s.running && !s.direct && s.note);
  const unlinked = list.filter(d => d.id && !(d.macs || []).length && d.mac);
  const link = async () => {
    let n = 0;
    for (const d of unlinked) {
      try { await api('PUT', '/devices/' + d.id, { name: d.name, addrs: d.addrs || [], macs: [d.mac] }); n++; } catch (e) { toast(d.name + ': ' + e.message, 'err'); }
    }
    if (n) toast(plural(n, 'device', 'devices') + ' now known by hardware address.');
    route();
  };
  return h('div', { class: 'card', id: 'macs' },
    h('h2', {}, 'Tell devices apart by hardware address ', h('span', { class: 'pill ' + (m.on ? 'ok' : '') }, m.on ? 'On' : 'Off')),
    h('p', { class: 'muted' }, 'DNServ normally knows a device by its IP address, so when your router gives a device a new one, its name, group and history stay with the old address. ',
      'Turned on, a small helper next to DNServ on each server reads the server\u2019s neighbor (ARP) table, and devices are known by their hardware (MAC) address instead. A server with its own address on your network (a macvlan network, as on a NAS) reads its own table and needs no helper. ',
      'It only sees devices on the same network as the server: ones behind another router keep using their IP address. Phones and laptops use a private hardware address for each Wi-Fi network, which stays the same for your network.'),
    m.on ? h('ul', { class: 'plain' }, servers.map(s => h('li', {}, h('b', {}, s.server), ': ',
      s.unreachable ? h('span', { class: 'muted' }, 'not reachable')
        : s.direct ? [h('span', { class: 'badge ok' }, 'Sees devices directly'), ' ', h('span', { class: 'muted small' }, plural(s.own, 'address', 'addresses') + ' known. This server has its own address on your network, so it reads its own table and needs no helper.'), s.running ? [' ', h('span', { class: 'badge' }, 'Helper running'), ' ', h('span', { class: 'muted small' }, 'adds ' + plural(s.entries, 'address', 'addresses') + ' from the host')] : null]
        : s.running ? [h('span', { class: 'badge ok' }, 'Helper running'), ' ', h('span', { class: 'muted small' }, plural(s.entries, 'address', 'addresses') + ' known')]
          : [h('span', { class: 'badge warn' }, 'Helper not running'), ' ', h('span', { class: 'muted small' }, s.note || (s.helper ? 'Starting\u2026' : 'Waiting for the updater to start it\u2026'))]))) : null,
    m.on && anyManual ? h('details', { class: 'mt-s', open: true }, h('summary', {}, 'Add the helper by hand'),
      h('p', { class: 'muted small' }, 'Add these three parts to that server\u2019s docker-compose.yml, then run ', h('code', {}, 'docker compose up -d'), ' (in Container Manager or Portainer: stop the project, edit it, then build and start it again). It has no privileges and opens no ports; it only shares the table with DNServ through the ', h('code', {}, 'dnserv-updater'), ' volume, which the standard compose file already gives DNServ.'),
      h('pre', { class: 'code small' }, MAC_SNIPPET),
      h('div', { class: 'actions' }, h('button', { type: 'button', onclick: (ev) => navigator.clipboard.writeText(MAC_SNIPPET).then(() => { ev.target.textContent = 'Copied'; }) }, 'Copy'))) : null,
    m.on && unlinked.length && can('devices.manage') ? h('p', {}, plural(unlinked.length, 'named device has', 'named devices have') + ' no hardware address saved yet. ',
      h('button', { type: 'button', class: 'link', onclick: link }, 'Save the one each has now')) : null,
    admin ? h('div', { class: 'actions' }, m.on ? h('button', { type: 'button', onclick: () => set(false) }, 'Turn off')
      : h('button', { type: 'button', class: 'primary', onclick: () => set(true) }, 'Turn on'))
      : h('p', { class: 'muted small' }, 'Only an admin can turn this on or off.'));
}

const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
function daysText(days) {
  const k = days.join(',');
  if (k === '0,1,2,3,4,5,6') return 'every day';
  if (k === '1,2,3,4,5') return 'weekdays';
  if (k === '0,6') return 'weekends';
  if (k === '0,1,2,3,4') return 'school nights (Sun–Thu)';
  return days.map(d => DAYS[d]).join(', ');
}

// blockedText says what a schedule blocks: "2 domains", "3 services" or
// "1 domain and 2 services".
function blockedText(rules, services) {
  const parts = [];
  if (rules || !services) parts.push(plural(rules, 'domain', 'domains'));
  if (services) parts.push(plural(services, 'service', 'services'));
  return parts.join(' and ');
}

// groupRulesText sums up a group's filtering for the Groups table.
function groupRulesText(g, lists) {
  const parts = [];
  if (g.list_mode !== 'choose') parts.push('Household blocklists');
  else if (!(g.lists || []).length) parts.push('No blocklists');
  else {
    const names = g.lists.map(u => ((lists || []).find(l => l.url === u) || { name: u }).name || u);
    parts.push(names.length > 3 ? plural(names.length, 'own list', 'own lists') : 'Own lists: ' + names.join(', '));
  }
  if (g.household_rules === 'off') parts.push('no household rules');
  const own = (g.rules || []).length + (g.targeted || []).length;
  if (own) parts.push(plural(own, 'rule', 'rules'));
  if ((g.services || []).length) parts.push(plural(g.services.length, 'blocked service', 'blocked services'));
  return parts.join(', ');
}

// groupListPicker chooses a group's blocklists: the household's, or its
// own pick of the lists in the filtering settings (category bundles tick
// several at once, adding lists not there yet when the user may). read()
// returns { list_mode, lists, add_lists }.
function groupListPicker(g, choices) {
  choices = (choices || []).slice();
  const own = g.list_mode === 'choose';
  const picked = new Set(own ? (g.lists || []) : choices.filter(l => l.enabled).map(l => l.url));
  const added = new Map(); // url -> {name, url}, from bundles
  const rows = h('div', { class: 'perms list-pick' });
  const draw = () => {
    rows.replaceChildren(...choices.map(l => h('label', { class: 'inline', title: l.url },
      h('input', { type: 'checkbox', 'data-url': l.url, checked: picked.has(l.url), onchange: (ev) => { if (ev.target.checked) picked.add(l.url); else picked.delete(l.url); syncBundles(); } }),
      l.name || l.url, l.allowlist ? h('span', { class: 'badge ok' }, 'allow') : null,
      !l.enabled ? h('span', { class: 'muted small' }, added.has(l.url) ? ' (new, groups only)' : ' (off for the household)') : null)));
    if (!choices.length) rows.append(h('p', { class: 'muted small' }, 'No lists yet. Add some under Filtering → Blocklists.'));
  };
  const bundleBox = h('div', { class: 'perms' }, h('span', { class: 'muted small' }, 'Loading categories…'));
  let bundles = [];
  const mayAdd = can('lists.manage');
  const usable = (b) => mayAdd || b.lists.every(l => choices.some(c => c.url === l.url));
  const syncBundles = () => bundleBox.querySelectorAll('[data-bundle]').forEach(c => {
    const b = bundles.find(x => x.id === c.dataset.bundle);
    c.checked = b.lists.every(l => picked.has(l.url));
  });
  loadBundles().then((bs) => {
    bundles = bs;
    bundleBox.replaceChildren(...bs.map(b => h('label', { class: 'inline', title: b.about + ' ' + b.lists.map(l => l.name).join(', ') },
      h('input', { type: 'checkbox', 'data-bundle': b.id, disabled: !usable(b), onchange: (ev) => {
        if (ev.target.checked) {
          b.lists.forEach(l => {
            if (!choices.some(c => c.url === l.url)) { choices.push({ name: l.name, url: l.url, enabled: false }); added.set(l.url, l); }
            picked.add(l.url);
          });
        } else {
          const keep = new Set(bundles.filter(o => o !== b && o.lists.every(l => picked.has(l.url))).flatMap(o => o.lists.map(l => l.url)));
          b.lists.forEach(l => { if (!keep.has(l.url)) picked.delete(l.url); });
        }
        draw(); syncBundles();
      } }), b.name)));
    if (!mayAdd && bs.some(b => !usable(b))) bundleBox.append(h('p', { class: 'muted small' }, 'Greyed-out categories have lists that aren’t in the filtering settings yet; someone who can manage blocklists can add them.'));
    syncBundles();
  }).catch(e => fill(bundleBox, h('p', { class: 'muted small' }, "Couldn't load the categories: " + e.message)));
  const pickBox = h('div', { class: 'indent', hidden: !own },
    h('p', { class: 'muted small' }, 'Tick a category to tick its lists, or pick lists one by one. A list switched off for the household is downloaded for this group only.'),
    bundleBox, h('p', { class: 'muted small mt-s' }, 'Lists:'), rows);
  const mode = h('select', { id: 'glmode', name: 'lmode', onchange: () => { pickBox.hidden = mode.value !== 'choose'; } },
    h('option', { value: '', selected: !own }, 'Same as the household'),
    h('option', { value: 'choose', selected: own }, 'Choose lists for this group'));
  draw();
  const box = h('div', {}, h('label', { for: 'glmode' }, 'Blocklists'), mode, pickBox);
  box.read = () => mode.value !== 'choose' ? { list_mode: '', lists: [], add_lists: [] } : {
    list_mode: 'choose', lists: choices.filter(l => picked.has(l.url)).map(l => l.url),
    add_lists: [...added.values()].filter(l => picked.has(l.url)).map(l => ({ name: l.name, url: l.url })),
  };
  return box;
}

function groupsCard(groups, devs, gs) {
  const manage = can('devices.manage');
  const named = devs.filter(d => d.id);
  return h('div', { class: 'card' },
    h('h2', {}, 'Groups'),
    h('p', { class: 'muted' }, 'Give some devices their own rules, such as a bedtime for the kids’ tablets. Devices not in a group use the household settings.'),
    groups.length ? h('div', { class: 'scroll' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Group'), h('th', {}, 'Devices'), h('th', {}, 'Rules'), h('th', {}, 'Schedules'), manage ? h('th', {}) : null)),
      h('tbody', {}, groups.map(g => h('tr', {},
        h('td', {}, h('b', {}, g.name), g.active.length ? h('div', {}, h('span', { class: 'badge bad nowrap' }, g.active.join(', ') + ' on now')) : null),
        h('td', { class: 'small' }, g.devices.length ? g.devices.map(id => (named.find(d => d.id === id) || { name: id }).name).join(', ') : h('span', { class: 'muted' }, 'none yet')),
        h('td', { class: 'small' }, groupRulesText(g, gs.lists)),
        h('td', { class: 'small' }, g.schedules.length ? g.schedules.map(sc => h('div', {}, sc.name, ': ', sc.block_all ? 'no internet' : 'blocks ' + blockedText(sc.rules.length, (sc.services || []).length), ', ', sc.start, '–', sc.end, ' ', daysText(sc.days))) : h('span', { class: 'muted' }, 'none')),
        manage ? h('td', { class: 'nowrap' },
          h('button', { class: 'link', onclick: () => editGroup(g, named, gs) }, 'Edit'),
          h('button', { class: 'link danger', onclick: async () => {
            if (!(await ask('Delete the group "' + g.name + '"? Its devices go back to the household settings.', 'Delete group'))) return;
            try { await api('DELETE', '/groups/' + g.id); route(); } catch (e) { toast(e.message, 'err'); }
          } }, 'Delete')) : null))))) : null,
    h('p', { class: 'muted small' }, 'Schedules follow ', h('b', {}, gs.time_zone), ' time (now ', gs.now, ').', can('network.manage') ? [' ', h('a', { href: '#/general?card=timezone' }, 'Change')] : null),
    manage ? h('div', { class: 'actions' },
      named.length ? h('button', { onclick: () => editGroup(null, named, gs) }, 'Add a group')
        : h('p', { class: 'muted small' }, 'Name a device first (Name it, above), then you can put it in a group.')) : null);
}

// ---------- blocked services ----------

let servicesCache = null;
let tldsCache = null;
const loadServices = () => (servicesCache = servicesCache || api('GET', '/services').then(r => { tldsCache = r.tlds || null; return r.services; }).catch((e) => { servicesCache = null; throw e; }));

// countryName turns a code (AU, or a top-level domain such as uk) into a
// name in the browser's language.
let regionNames = null;
function countryName(cc) {
  if (!cc) return '';
  const up = cc.toUpperCase(), code = { UK: 'GB', SU: 'SU', AC: 'AC', EU: 'EU' }[up] || up;
  if (code === 'SU') return 'Soviet Union (old)';
  if (code === 'EU') return 'European Union';
  try {
    regionNames = regionNames || new Intl.DisplayNames([navigator.language || 'en'], { type: 'region' });
    return regionNames.of(code) || up;
  } catch (_) { return up; }
}

// flag is a country's flag emoji (two regional indicator letters).
const flag = (cc) => cc && /^[A-Za-z]{2}$/.test(cc) ? String.fromCodePoint(...[...cc.toUpperCase()].map(c => 0x1f1a5 + c.charCodeAt(0))) : '';

// tldPicker lets top-level domains be blocked like services ("tld:ru").
// Laid out like the services: one row per group, a count of what's
// blocked in each, and the often-abused endings as toggles.
function tldPicker(selected, tlds) {
  const ids = new Set(selected.filter(id => id.startsWith('tld:')));
  const known = new Set([...tlds.abused, ...tlds.country].map(t => 'tld:' + t));
  const generic = new Set(tlds.generic || []);
  const cb = (t, text, title, cls) => h('label', { class: cls || 'inline', title: title || ('Blocks every name ending in .' + t) },
    h('input', { type: 'checkbox', 'data-service': 'tld:' + t, checked: ids.has('tld:' + t) }), text);
  const abused = tlds.abused.slice().sort();
  const countries = tlds.country.map(t => ({ t, name: countryName(t) })).sort((a, b) => a.name.localeCompare(b.name));
  // Country endings used worldwide (.io, .tv) sit apart, so the long list
  // needs no badges; each row is one line: ending, then country.
  const row = (c) => {
    const el = cb(c.t, [h('span', { class: 'tld-code' }, '.' + c.t), h('span', { class: 'tld-name' }, c.name)],
      (generic.has(c.t) ? c.name + ': used worldwide, not just there. ' : c.name + '. ') + 'Blocks every name ending in .' + c.t);
    el.dataset.search = ('.' + c.t + ' ' + c.name).toLowerCase();
    return el;
  };
  const worldwide = countries.filter(c => generic.has(c.t));
  const list = h('div', { class: 'tld-scroll' },
    worldwide.length ? h('div', { class: 'tld-group' }, h('div', { class: 'small tld-head' }, 'Used worldwide (blocking these blocks many ordinary sites)'),
      h('div', { class: 'perms tld-list' }, worldwide.map(row))) : null,
    h('div', { class: 'tld-group' }, h('div', { class: 'small tld-head' }, 'Mostly used in their country'),
      h('div', { class: 'perms tld-list' }, countries.filter(c => !generic.has(c.t)).map(row))));
  const search = h('input', { type: 'search', placeholder: 'Find a country or ending', 'aria-label': 'Find a country ending', class: 'mt-s', oninput: (ev) => {
    ev.stopPropagation(); // finding isn't a change to save
    const q = search.value.trim().toLowerCase().replace(/^\./, '');
    list.querySelectorAll('label').forEach(l => { l.hidden = !!q && !l.dataset.search.includes(q); });
    list.querySelectorAll('.tld-group').forEach(g => { g.hidden = !g.querySelector('label:not([hidden])'); });
  } });
  const sum = h('summary', {});
  const other = h('input', { type: 'text', spellcheck: 'false', placeholder: '.example, .xn--p1ai', 'aria-label': 'Other endings to block',
    value: [...ids].filter(id => !known.has(id)).map(id => '.' + id.slice(4)).join(', ') });
  const abusedBox = h('div', { class: 'svc-tiles' }, abused.map(t => cb(t, '.' + t, 'Cheap or free names that host a lot of scams and malware. Blocks every name ending in .' + t, 'svc-tile')));
  const abusedCount = h('span', { class: 'svc-count' });
  const countryCount = h('span', { class: 'svc-count' });
  const allBtn = h('button', { type: 'button', class: 'link small', onclick: () => {
    const boxes = [...abusedBox.querySelectorAll('input')];
    const all = boxes.every(c => c.checked);
    boxes.forEach(c => { c.checked = !all; });
    box.dispatchEvent(new Event('change', { bubbles: true }));
  } });
  const box = h('div', { class: 'svc-cats tld-pick' },
    h('div', { class: 'svc-cat' },
      h('div', { class: 'svc-cat-head' }, h('span', { class: 'svc-cat-name' }, 'Often abused'), abusedCount, allBtn),
      h('div', {}, h('p', { class: 'muted small svc-note' }, 'Cheap or free endings that host a lot of scams and malware.'), abusedBox)),
    h('div', { class: 'svc-cat' },
      h('div', { class: 'svc-cat-head' }, h('span', { class: 'svc-cat-name' }, 'Countries'), countryCount),
      h('details', {}, sum, search, list)),
    h('div', { class: 'svc-cat' },
      h('div', { class: 'svc-cat-head' }, h('label', { class: 'svc-cat-name', for: 'tld-other-' + (++tldPickerSeq) }, 'Other endings')),
      h('div', {}, Object.assign(other, { id: 'tld-other-' + tldPickerSeq }), h('p', { class: 'muted small svc-note' }, 'Separate with commas or spaces.'))));
  const count = (el, n, of) => { el.textContent = n ? n + ' blocked' : (of ? of + ' endings' : ''); el.classList.toggle('on', !!n); };
  const upd = () => {
    const a = abusedBox.querySelectorAll('input:checked').length, c = list.querySelectorAll('input:checked').length;
    count(abusedCount, a, abused.length);
    count(countryCount, c, countries.length);
    allBtn.textContent = a === abused.length ? 'Unblock all' : 'Block all';
    sum.textContent = c ? 'Show all country endings' : 'Choose country endings';
  };
  box.addEventListener('change', upd);
  upd();
  box.readOther = () => other.value.split(/[\s,]+/).map(x => x.trim().toLowerCase().replace(/^\.+/, '')).filter(x => /^([a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(x)).map(x => 'tld:' + x);
  box.count = () => box.querySelectorAll('input:checked').length + box.readOther().length;
  return box;
}
let tldPickerSeq = 0;

let bundlesCache = null;
const loadBundles = () => (bundlesCache = bundlesCache || api('GET', '/lists/bundles').then(r => r.bundles).catch((e) => { bundlesCache = null; throw e; }));

// bundlePicker shows the category bundles as ticks. With an editor (the
// blocklist table) ticking adds or removes the bundle's rows there; a
// bundle is ticked while all its lists are present and on. Without one,
// read() returns the ticked bundles' lists (used by the setup wizard).
function bundlePicker(editor, on) {
  const box = h('div', { class: 'choices bundles' }, h('p', { class: 'muted small' }, 'Loading categories…'));
  let all = [];
  const has = (b) => editor ? b.lists.every(l => editor.enabled(l.url)) : (on || new Set()).has(b.id);
  const sync = () => box.querySelectorAll('[data-bundle]').forEach(c => { c.checked = has(all.find(b => b.id === c.dataset.bundle)); });
  const toggle = (b, tick) => {
    if (!editor) return;
    if (tick) b.lists.forEach(l => editor.add(l));
    else {
      // Keep lists another ticked bundle also needs.
      const keep = new Set(all.filter(o => o !== b && has(o)).flatMap(o => o.lists.map(l => l.url)));
      b.lists.forEach(l => { if (!keep.has(l.url)) editor.drop(l.url); });
    }
    sync();
  };
  loadBundles().then((bs) => {
    all = bs;
    box.replaceChildren(...bs.map(b => h('div', { class: 'bundle' },
      h('label', { class: 'choice' },
        h('input', { type: 'checkbox', 'data-bundle': b.id, onchange: (ev) => toggle(b, ev.target.checked) }),
        h('span', {}, h('b', {}, b.name), h('span', { class: 'muted small' }, b.about + ' ' + (b.lists.length === 1 ? '1 list.' : b.lists.length + ' lists.')),
          b.warning ? h('span', { class: 'small warn-text' }, ' ' + b.warning) : null)),
      h('button', { type: 'button', class: 'bundle-info', 'aria-label': 'Where the ' + b.name + ' lists come from', title: 'Where these lists come from', onclick: () => bundleSources(b) }, 'i'))));
    sync();
  }).catch(e => fill(box, h('p', { class: 'muted small' }, "Couldn't load the categories: " + e.message)));
  if (editor) {
    editor.addEventListener('change', sync);
    editor.addEventListener('click', () => setTimeout(sync));
  }
  box.read = () => all.filter(b => box.querySelector(`[data-bundle="${b.id}"]`)?.checked).flatMap(b => b.lists);
  return box;
}

// bundleSources explains where a category's lists come from: who keeps
// each one, what it covers, and links to its project and the list itself.
function bundleSources(b) {
  dialog(b.name + ': where the lists come from', [
    h('p', { class: 'muted' }, 'Ticking this category adds ' + (b.lists.length === 1 ? 'this list' : 'these ' + b.lists.length + ' lists') +
      ' to your blocklists. Each is kept by its own maintainer; DNServ downloads the latest copy on its usual schedule. The Blocklists table shows when each one last changed.'),
    h('ul', { class: 'bundle-src' }, b.lists.map(l => h('li', {},
      h('b', {}, l.name),
      l.covers ? h('span', { class: 'small' }, l.covers) : null,
      h('span', { class: 'muted small' },
        l.by ? 'Kept by ' + l.by + '. ' : '',
        l.home ? h('a', { href: l.home, target: '_blank', rel: 'noopener' }, 'Project page') : null,
        l.home ? ' · ' : '',
        h('a', { href: l.url, target: '_blank', rel: 'noopener' }, 'The list'))))),
    h('div', { class: 'actions' }, h('button', { type: 'button', onclick: (ev) => ev.target.closest('dialog').close() }, 'Close')),
  ]);
}

// servicePicker shows the blocked services, one row per category with a
// count, as toggles that light up when blocked. A search box narrows them
// and the blocked ones are listed at the top, each with a × to unblock.
// The top-level domain picker is built alongside: on the settings page it
// goes in its own section (picker.tld); in dialogs it sits below.
function servicePicker(selected, label, collapsed) {
  selected = selected || [];
  const box = h('div', { class: 'services', 'aria-label': label || 'Blocked services' }, h('p', { class: 'muted small' }, 'Loading services…'));
  let loaded = false;
  let tld = null;
  const tldSlot = h('div', { class: 'tld-slot' });
  loadServices().then((all) => {
    const cats = [];
    all.forEach(sv => { if (!cats.includes(sv.category)) cats.push(sv.category); });
    tld = tldsCache ? tldPicker(selected, tldsCache) : null;
    const chips = h('div', { class: 'svc-chosen', 'aria-live': 'polite' });
    const none = h('p', { class: 'muted small', hidden: true }, 'No service matches. Block any other site with a custom rule.');
    const rows = cats.map(c => {
      const tiles = all.filter(sv => sv.category === c).map(sv => {
        const el = h('label', { class: 'svc-tile', title: sv.domains.join(', ') },
          h('input', { type: 'checkbox', 'data-service': sv.id, checked: selected.includes(sv.id) }), sv.name);
        el.dataset.search = (sv.name + ' ' + c).toLowerCase();
        el.dataset.domains = sv.domains.join(' ').toLowerCase();
        return el;
      });
      const n = h('span', { class: 'svc-count' });
      const allBtn = h('button', { type: 'button', class: 'link small', onclick: () => {
        const shown = tiles.filter(t => !t.hidden); // while searching, only the ones found
        const on = shown.every(t => t.firstChild.checked);
        shown.forEach(t => { t.firstChild.checked = !on; });
        box.dispatchEvent(new Event('change', { bubbles: true }));
      } });
      const row = h('div', { class: 'svc-cat' }, h('div', { class: 'svc-cat-head' }, h('span', { class: 'svc-cat-name' }, c), n, allBtn), h('div', { class: 'svc-tiles' }, tiles));
      row.upd = () => {
        const k = tiles.filter(t => t.firstChild.checked).length;
        n.textContent = k ? k + ' of ' + tiles.length + ' blocked' : tiles.length + (tiles.length === 1 ? ' service' : ' services');
        n.classList.toggle('on', !!k);
        const shown = tiles.filter(t => !t.hidden);
        const word = shown.length < tiles.length ? ' these' : ' all';
        allBtn.textContent = (shown.every(t => t.firstChild.checked) ? 'Unblock' : 'Block') + word;
      };
      row.tiles = tiles;
      return row;
    });
    const search = h('input', { type: 'search', placeholder: 'Find a service, such as Roblox or tiktok.com', 'aria-label': 'Find a service', oninput: (ev) => {
      ev.stopPropagation(); // finding isn't a change to save
      const q = search.value.trim().toLowerCase();
      rows.forEach(r => {
        // Names match anywhere; domains match from their start (tiktok.com,
        // not every domain with "ok" in it).
        r.tiles.forEach(t => { t.hidden = !!q && !t.dataset.search.includes(q) && !t.dataset.domains.split(' ').some(d => d.startsWith(q)); });
        r.hidden = !r.tiles.some(t => !t.hidden);
      });
      none.hidden = rows.some(r => !r.hidden);
      rows.forEach(r => r.upd());
    } });
    const upd = () => {
      rows.forEach(r => r.upd());
      const on = rows.flatMap(r => r.tiles).filter(t => t.firstChild.checked);
      fill(chips, on.length ? [h('span', { class: 'small muted' }, 'Blocked now:'), on.map(t => h('button', { type: 'button', class: 'svc-chip', title: 'Unblock ' + t.textContent, 'aria-label': 'Unblock ' + t.textContent,
        onclick: () => { t.firstChild.checked = false; box.dispatchEvent(new Event('change', { bubbles: true })); } }, t.textContent, h('span', { 'aria-hidden': 'true' }, '×')))]
        : h('span', { class: 'small muted' }, 'No services blocked yet.'));
    };
    box.replaceChildren(h('div', { class: 'svc-tools' }, search, chips), h('div', { class: 'svc-cats' }, rows), none, tldSlot);
    box.addEventListener('change', upd);
    upd();
    if (tld) {
      if (collapsed) tldSlot.append(h('div', { class: 'muted small mt' }, 'Top-level domains'), tld);
    }
    if (box.tld) box.tld.replaceChildren(tld || h('p', { class: 'muted small' }, 'This server has no list of endings.'));
    loaded = true;
  }).catch(e => {
    fill(box, h('p', { class: 'muted small' }, "Couldn't load the services: " + e.message));
    if (box.tld) box.tld.replaceChildren();
  });
  box.read = () => {
    if (!loaded) return selected.slice();
    const out = [...box.querySelectorAll('[data-service]'), ...(tld && !box.contains(tld) ? tld.querySelectorAll('[data-service]') : [])].filter(c => c.checked).map(c => c.dataset.service);
    if (tld) tld.readOther().forEach(id => { if (!out.includes(id)) out.push(id); });
    else selected.filter(id => id.startsWith('tld:') && !out.includes(id)).forEach(id => out.push(id));
    return out;
  };
  if (!collapsed) {
    // Where the top-level domains go: the caller places box.tld.
    box.tld = h('div', { class: 'tld-section' }, h('p', { class: 'muted small' }, 'Loading…'));
    return box;
  }
  // In dialogs: folded away, with a summary of what's ticked.
  const sum = h('summary', {});
  const names = () => {
    const ids = box.read();
    if (!ids.length) return 'None. Choose services';
    const byId = {}; (servicesCache && loaded ? [...box.querySelectorAll('[data-service]')] : []).forEach(c => { byId[c.dataset.service] = c.parentNode.textContent; });
    return ids.map(id => byId[id] ? byId[id].replace(/used worldwide$/, '') : id.startsWith('tld:') ? '.' + id.slice(4) : id).join(', ');
  };
  const det = h('details', { class: 'services-pick' }, sum, box);
  const upd = () => { sum.textContent = names(); };
  box.addEventListener('change', upd);
  loadServices().then(() => setTimeout(upd)).catch(() => {});
  upd();
  det.read = box.read;
  return det;
}

// describeRule reads one custom rule (AdGuard style) for the readable
// rules view. It mirrors internal/filter's parser closely enough to say
// what a rule does; the server still checks every rule when it's saved.
function describeRule(line) {
  const r = { line, allow: false, important: false, clients: [], except: [], bad: false, kind: 'other', target: line, others: [] };
  let s = line.trim();
  if (s.startsWith('@@')) { r.allow = true; s = s.slice(2); }
  const isRe = (x) => x.length > 2 && x[0] === '/' && x[x.length - 1] === '/';
  const i = s.lastIndexOf('$');
  if (i > 0 && !isRe(s) && !(s.startsWith('/') && s.lastIndexOf('/') > i)) {
    // Split the modifiers at commas and $client names at "|", outside quotes.
    const split = (str, sep) => {
      const out = []; let cur = '', q = '';
      for (let k = 0; k < str.length; k++) {
        const c = str[k];
        if (q) { if (c === '\\' && k + 1 < str.length) { cur += c + str[++k]; continue; } if (c === q) q = ''; cur += c; continue; }
        if (c === "'" || c === '"') { q = c; cur += c; continue; }
        if (c === sep) { out.push(cur); cur = ''; continue; }
        cur += c;
      }
      out.push(cur);
      return out;
    };
    for (const m of split(s.slice(i + 1), ',').map(x => x.trim())) {
      if (m === 'important') r.important = true;
      else if (m === 'badfilter') r.bad = true;
      else if (m.startsWith('denyallow=')) r.except = m.slice(10).split('|').map(x => x.trim()).filter(Boolean);
      else if (m.startsWith('client=')) {
        r.clients = split(m.slice(7), '|').map(c => {
          c = c.trim();
          if (c.length >= 2 && (c[0] === "'" || c[0] === '"') && c[c.length - 1] === c[0]) c = c.slice(1, -1).split('\\' + c[0]).join(c[0]);
          return c.trim();
        }).filter(Boolean);
      } else if (m) r.others.push(m);
    }
    s = s.slice(0, i);
  }
  const plain = /^[a-z0-9_-]+(\.[a-z0-9_-]+)*\.?$/i;
  const fields = s.split(/\s+/).filter(Boolean);
  if (isRe(s)) { r.kind = 'regex'; r.target = s; }
  else if (fields.length >= 2 && /^[0-9a-f:.]+$/i.test(fields[0]) && fields.slice(1).every(f => plain.test(f))) {
    r.kind = 'hosts'; r.target = fields.slice(1).join(' '); r.names = fields.slice(1).map(f => f.toLowerCase().replace(/\.$/, ''));
  } else {
    let d = s;
    const suffix = d.startsWith('||');
    if (suffix) d = d.slice(2);
    d = d.replace(/\^\|?$/, '');
    if (d.startsWith('*.') && plain.test(d.slice(2)) && !suffix) { r.kind = 'sub'; r.target = d.slice(2).toLowerCase(); }
    else if (plain.test(d)) { r.kind = suffix ? 'suffix' : 'exact'; r.target = d.toLowerCase().replace(/\.$/, ''); }
    else { r.kind = 'pattern'; r.target = s.replace(/^\|\|?/, '').replace(/\^\|?$/, ''); }
  }
  return r;
}

// ruleCovers reports whether rule a covers every name rule b covers, for
// the simple kinds (one domain); patterns and regexes return false.
function ruleCovers(a, b) {
  const under = (n, d) => n === d || n.endsWith('.' + d);
  const names = b.kind === 'hosts' ? b.names : [b.target];
  if (!['suffix', 'exact', 'sub', 'hosts'].includes(b.kind)) return false;
  return names.every(n => {
    switch (a.kind) {
      case 'suffix': return under(n, a.target);
      case 'sub': return b.kind === 'sub' ? under(n, a.target) : n.endsWith('.' + a.target);
      case 'exact': return (b.kind === 'exact' || b.kind === 'hosts') && n === a.target;
      case 'hosts': return (b.kind === 'exact' || b.kind === 'hosts') && a.names.includes(n);
    }
    return false;
  });
}

// rulesView shows the custom rules textarea as a list people can read:
// what's blocked, what's allowed, for whom, and which rule wins. The
// textarea stays the one copy of the rules; the list is drawn from it and
// its buttons edit it, so "Edit as text" and Save work as before.
function rulesView(ta, textHelp) {
  const KEY = 'rulesMode';
  let mode = store.get(KEY) === 'text' ? 'text' : 'list';
  let known = null; // lower-cased group and device names, once loaded
  const box = h('div', { class: 'rules-list', 'aria-live': 'polite' });
  const summary = h('div', { class: 'rules-sum' });
  const search = h('input', { type: 'search', placeholder: 'Find a rule, such as apple.com', 'aria-label': 'Find a rule', oninput: (ev) => { ev.stopPropagation(); draw(); } });
  const changed = () => { ta.dispatchEvent(new Event('input', { bubbles: true })); draw(); };
  const raw = () => ta.value.split('\n');
  const setLine = (n, text) => {
    const all = raw();
    if (text === null) all.splice(n, 1); else all[n] = text;
    ta.value = all.join('\n');
    changed();
  };

  const addIn = h('input', { type: 'text', spellcheck: 'false', autocapitalize: 'off', placeholder: 'Domain, such as ads.example.com', 'aria-label': 'Domain to add',
    onkeydown: (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); add(addBlock.getAttribute('aria-pressed') === 'true' ? 'block' : 'allow'); } },
    oninput: (ev) => ev.stopPropagation() });
  const pick = (b) => { addBlock.setAttribute('aria-pressed', String(b === addBlock)); addAllow.setAttribute('aria-pressed', String(b === addAllow)); };
  const addBlock = h('button', { type: 'button', 'aria-pressed': 'true', onclick: () => pick(addBlock) }, 'Block');
  const addAllow = h('button', { type: 'button', 'aria-pressed': 'false', onclick: () => pick(addAllow) }, 'Allow');
  const addErr = h('span', { class: 'small bad-text', role: 'alert' });
  const add = (how) => {
    let v = addIn.value.trim();
    addErr.textContent = '';
    if (!v) { addIn.focus(); return; }
    // A bare domain becomes "||domain^" (it and its subdomains); anything
    // that already looks like a rule is kept as typed.
    v = v.replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
    let rule = /^[a-z0-9_.-]+$/i.test(v) ? '||' + v.toLowerCase().replace(/^\.+|\.+$/g, '') + '^' : v;
    if (how === 'allow' && !rule.startsWith('@@')) rule = '@@' + rule;
    if (raw().some(l => l.trim() === rule)) { addErr.textContent = 'That rule is already there.'; return; }
    const v0 = ta.value.replace(/\s+$/, '');
    ta.value = v0 ? v0 + '\n' + rule : rule;
    addIn.value = '';
    changed();
  };
  const adder = h('div', { class: 'rules-add' }, addIn, h('div', { class: 'seg', role: 'group', 'aria-label': 'Block or allow' }, addBlock, addAllow),
    h('button', { type: 'button', onclick: () => add(addBlock.getAttribute('aria-pressed') === 'true' ? 'block' : 'allow') }, 'Add'), addErr);

  const scope = (r) => {
    switch (r.kind) {
      case 'suffix': return 'and all its subdomains';
      case 'exact': return 'only this exact name';
      case 'sub': return 'its subdomains, not ' + r.target + ' itself';
      case 'hosts': return 'only these exact names';
      case 'pattern': return 'every name matching this pattern';
      case 'regex': return 'every name matching this regular expression';
    }
    return '';
  };

  const draw = () => {
    const rows = [];
    raw().forEach((l, n) => { const t = l.trim(); if (t && t[0] !== '#' && t[0] !== '!') rows.push(Object.assign(describeRule(t), { n })); });
    const everyone = rows.filter(r => !r.clients.length && !r.bad);
    const seen = {};
    const notes = (r) => {
      const out = [];
      const key = r.line.replace(/\s+/g, '');
      if (seen[key] !== undefined && seen[key] !== r.n) out.push(['muted', 'Same as another rule in the list, so it does nothing extra.']);
      else seen[key] = r.n;
      if (r.bad) return out;
      if (!r.allow) {
        const pool = r.clients.length ? [] : everyone;
        const winner = pool.find(a => a.allow && ruleCovers(a, r));
        if (winner) out.push(['warn', 'Never blocks: your allow rule for ' + winner.target + ' wins' + (r.important ? ', even though this one is marked important.' : '.')]);
        if (r.clients.length) {
          const a = everyone.find(x => x.allow && ruleCovers(x, r));
          if (a) out.push(['muted', 'Blocks it on these devices, even though ' + a.target + ' is allowed for everyone.']);
        }
      } else if (r.clients.length) {
        const b = everyone.find(x => !x.allow && ruleCovers(r, x));
        if (b) out.push(['muted', 'Lets these devices past your block on ' + b.target + '.']);
      }
      if (r.clients.length && known) {
        const miss = r.clients.filter(c => !/^[0-9a-f:.]+$/i.test(c) && !known.has(c.toLowerCase()));
        if (miss.length) out.push(['warn', 'No group or device is called ' + miss.map(m => '“' + m + '”').join(' or ') + ', so ' + (miss.length === r.clients.length ? 'this rule applies to nobody.' : 'that part does nothing.')]);
      }
      return out;
    };
    const q = search.value.trim().toLowerCase();
    const shown = rows.filter(r => !q || r.line.toLowerCase().includes(q) || r.clients.some(c => c.toLowerCase().includes(q)));
    const row = (r) => {
      const verb = r.bad ? 'Turned off' : r.allow ? 'Allowed' : 'Blocked';
      const tags = [];
      if (r.clients.length) tags.push(h('span', { class: 'badge rule-for', title: 'Applies only to these groups, devices or addresses' }, 'Only for ' + r.clients.join(', ')));
      if (r.important) tags.push(h('span', { class: 'badge rule-imp', title: 'From AdGuard Home, where it lets a rule beat rules not marked important. Your rules already beat every list here, and allow beats block, so it changes nothing.' }, 'Important'));
      if (r.except.length) tags.push(h('span', { class: 'badge', title: 'These domains and their subdomains are left out' }, 'Except ' + r.except.join(', ')));
      if (r.others.length) tags.push(h('span', { class: 'badge' }, '$' + r.others.join(',')));
      const flip = r.bad ? null : h('button', { type: 'button', class: 'link small', title: (r.allow ? 'Block ' : 'Allow ') + r.target + ' instead',
        onclick: () => setLine(r.n, r.allow ? r.line.replace(/^@@/, '') : '@@' + r.line) }, r.allow ? 'Block instead' : 'Allow instead');
      return h('li', { class: 'rule ' + (r.bad ? 'off' : r.allow ? 'allow' : 'block'), title: r.line },
        h('span', { class: 'rule-ic', role: 'img', 'aria-label': verb }, r.bad ? '–' : r.allow ? '✓' : '⊘'),
        h('div', { class: 'rule-main' },
          h('div', { class: 'rule-name' }, h('span', { class: 'mono' }, r.target), h('span', { class: 'muted small' }, r.bad ? 'switches off the same rule in your blocklists' : scope(r))),
          tags.length ? h('div', { class: 'rule-tags' }, tags) : null,
          notes(r).map(([k, t]) => h('div', { class: 'small ' + (k === 'warn' ? 'rule-warn' : 'muted') }, t))),
        h('div', { class: 'rule-act' }, flip,
          h('button', { type: 'button', class: 'rule-x', title: 'Remove ' + r.line, 'aria-label': 'Remove ' + r.line, onclick: () => setLine(r.n, null) }, '×')));
    };
    const blocks = shown.filter(r => !r.allow && !r.bad), allows = shown.filter(r => r.allow && !r.bad), offs = shown.filter(r => r.bad);
    const nb = rows.filter(r => !r.allow && !r.bad).length, na = rows.filter(r => r.allow && !r.bad).length, nd = rows.filter(r => r.clients.length).length;
    fill(summary, rows.length ? [
      h('span', { class: 'pill bad' }, plural(nb, 'blocked')),
      h('span', { class: 'pill ok' }, plural(na, 'allowed')),
      nd ? h('span', { class: 'pill' }, nd + ' for some devices only') : null,
      rows.some(r => r.important) ? h('span', { class: 'pill' }, rows.filter(r => r.important).length + ' marked important') : null,
    ] : null);
    const sect = (title, list, cls) => list.length ? h('section', { class: 'rules-sect ' + cls }, h('h3', {}, title, ' ', h('span', { class: 'muted small' }, String(list.length))), h('ul', {}, list.map(row))) : null;
    fill(box, !rows.length ? h('p', { class: 'muted small' }, 'No custom rules yet. Add a domain below to block or allow it.')
      : !shown.length ? h('p', { class: 'muted small' }, 'No rule matches “' + search.value.trim() + '”.')
        : h('div', { class: 'rules-cols' }, sect('Blocked', blocks, 'block'), sect('Allowed', allows, 'allow'), sect('Turned off in your lists', offs, 'off')));
  };
  // A count with a word that stays the same ("3 blocked").
  function plural(n, w) { return fmtNum(n) + ' ' + w; }

  const how = h('details', { class: 'rules-how' }, h('summary', {}, 'Which rule wins'),
    h('ol', { class: 'small' },
      h('li', {}, 'Rules ', h('b', {}, 'for some devices'), ' come first on those devices. There, an allow rule wins over a block rule.'),
      h('li', {}, 'Then rules for ', h('b', {}, 'everyone'), '. An allow rule wins over a block rule, wherever it is in the list.'),
      h('li', {}, 'Your rules win over every blocklist, allowlist and blocked service.')),
    h('p', { class: 'small muted' }, h('b', {}, 'Important'), ' comes from AdGuard Home, where it lets a rule beat the rules that aren’t marked important. DNServ doesn’t need it: your rules already beat every list, and an allow rule of yours always wins over a block rule of yours. So it changes nothing here, and you can leave it or remove it.'));

  const listPane = h('div', { class: 'rules-pane' }, h('div', { class: 'rules-tools' }, search, summary), box, adder);
  const textPane = h('div', { class: 'rules-pane' }, ta, textHelp);
  const bList = h('button', { type: 'button', onclick: () => show('list') }, 'List');
  const bText = h('button', { type: 'button', onclick: () => show('text') }, 'Text');
  const show = (m) => {
    mode = m;
    store.set(KEY, m === 'text' ? 'text' : null);
    bList.setAttribute('aria-pressed', String(m === 'list'));
    bText.setAttribute('aria-pressed', String(m === 'text'));
    listPane.hidden = m !== 'list';
    textPane.hidden = m !== 'text';
    if (m === 'list') draw();
  };
  const out = h('div', { class: 'rules-view' },
    h('div', { class: 'rules-head' }, h('div', { class: 'seg', role: 'group', 'aria-label': 'Show rules as' }, bList, bText), how),
    listPane, textPane);
  show(mode);
  if (raw().some(l => /\$.*client=/.test(l))) {
    Promise.all([api('GET', '/devices'), api('GET', '/groups')]).then(([ds, gs]) => {
      known = new Set();
      (ds || []).forEach(d => d.name && known.add(d.name.toLowerCase()));
      ((gs && gs.groups) || []).forEach(g => g.name && known.add(g.name.toLowerCase()));
      if (mode === 'list') draw();
    }).catch(() => { /* names stay unchecked */ });
  }
  return out;
}

function scheduleEditor(sc) {
  const rules = h('textarea', { 'data-f': 'rules', spellcheck: 'false', class: 'short', placeholder: 'youtube.com\ntiktok.com', 'aria-label': 'Domains to block' }, (sc.rules || []).join('\n'));
  const svc = servicePicker(sc.services, 'Services to block during this time', true);
  const rulesBox = h('div', { hidden: sc.block_all }, h('p', { class: 'muted small' }, 'Services to block during this time:'), svc,
    h('p', { class: 'muted small mt-s' }, 'And other domains (subdomains included):'), rules);
  const box = h('fieldset', { class: 'sched' },
    h('div', { class: 'row' },
      h('input', { type: 'text', 'data-f': 'name', value: sc.name || '', placeholder: 'Name', 'aria-label': 'Schedule name', maxlength: 64 }),
      h('button', { type: 'button', class: 'link danger', onclick: () => box.remove() }, 'Remove')),
    h('div', { class: 'row mt-s days' }, DAYS.map((d, i) => h('label', { class: 'inline' }, h('input', { type: 'checkbox', 'data-day': i, checked: (sc.days || []).includes(i) }), d))),
    h('div', { class: 'row mt-s' },
      h('label', { class: 'inline' }, 'From ', h('input', { type: 'time', 'data-f': 'start', value: sc.start || '21:00', required: true })),
      h('label', { class: 'inline' }, 'until ', h('input', { type: 'time', 'data-f': 'end', value: sc.end || '07:00', required: true }))),
    h('div', { class: 'row mt-s' },
      h('label', { class: 'inline' }, h('input', { type: 'radio', name: 'mode-' + Math.random().toString(36).slice(2), value: 'all', checked: !!sc.block_all, onchange: () => { rulesBox.hidden = true; } }), 'Pause the internet'),
      h('label', { class: 'inline' }, h('input', { type: 'radio', name: '', value: 'some', checked: !sc.block_all, onchange: () => { rulesBox.hidden = false; } }), 'Block some domains')),
    rulesBox);
  // Both radios share one random name so each schedule is its own choice.
  const radios = box.querySelectorAll('input[type=radio]');
  radios[1].name = radios[0].name;
  box.read = () => ({
    name: box.querySelector('[data-f=name]').value.trim(),
    days: [...box.querySelectorAll('[data-day]')].filter(c => c.checked).map(c => +c.dataset.day),
    start: box.querySelector('[data-f=start]').value, end: box.querySelector('[data-f=end]').value,
    block_all: radios[0].checked, rules: radios[0].checked ? [] : lines(rules.value),
    services: radios[0].checked ? [] : svc.read(),
  });
  return box;
}

function editGroup(g, named, gs) {
  g = g || { name: '', devices: [], rules: [], schedules: [], targeted: [] };
  const gsvc = servicePicker(g.services, 'Services blocked for this group', true);
  const glists = groupListPicker(g, gs.lists);
  const targeted = g.targeted || [];
  const scheds = h('div', {}, g.schedules.map(scheduleEditor));
  const preset = (sc) => scheds.append(scheduleEditor(sc));
  const dlg = dialog(g.id ? 'Edit group' : 'Add a group', form({}, [
    h('label', { for: 'gname' }, 'Name'),
    h('input', { id: 'gname', name: 'name', type: 'text', value: g.name, required: true, maxlength: 64, placeholder: 'Kids', autofocus: true }),
    h('label', {}, 'Devices'),
    named.length > 8 ? h('input', { type: 'search', placeholder: 'Find a device', 'aria-label': 'Find a device', spellcheck: 'false', oninput: (ev) => {
      ev.target.nextElementSibling.querySelectorAll('label').forEach(l => { l.hidden = fuzzyScore(ev.target.value, l.dataset.k) < 0; });
    } }) : null,
    h('div', { class: 'perms' }, named.map(d => h('label', { class: 'inline', 'data-k': d.name + ' ' + (d.addrs || []).join(' '), title: (d.addrs || []).join(', ') || null },
      h('input', { type: 'checkbox', name: 'dev', value: d.id, checked: g.devices.includes(d.id) }), d.name))),
    h('h3', {}, 'Blocklists and rules'),
    glists,
    h('label', { class: 'inline mt' }, h('input', { type: 'checkbox', name: 'hrules', checked: g.household_rules !== 'off' }),
      'Use the household’s custom rules and blocked services'),
    h('p', { class: 'muted small' }, 'Untick for a device that shouldn’t follow your own rules, such as a work laptop. Choose no lists above as well to skip filtering for it entirely.'),
    h('label', { for: 'grules' }, 'Extra rules for this group'),
    h('textarea', { id: 'grules', name: 'rules', spellcheck: 'false', class: 'short', placeholder: '||games.example^\n@@||school.example^' }, g.rules.join('\n')),
    h('p', { class: 'muted small' }, 'Same syntax as custom rules. Allow rules here (', h('code', {}, '@@||site^'), ') beat everything, even schedules.'),
    targeted.length ? h('div', { class: 'small' }, h('p', { class: 'muted' }, 'Also for this group, from your custom rules:'),
      h('ul', { class: 'plain' }, targeted.map(r => h('li', {}, h('code', {}, r))))) : null,
    h('p', { class: 'muted small' }, 'A custom rule ending in ', h('code', {}, '$client=' + (/^[\w.-]+$/.test(g.name || 'Kids') ? g.name || 'Kids' : "'" + g.name + "'")),
      ' applies to this group only', can('rules.edit') ? [' (', h('a', { href: '#/rules' }, 'Custom rules'), ')'] : null, '.'),
    h('h3', {}, 'Blocked services'),
    h('p', { class: 'muted small' }, 'Blocked all the time for this group, on top of the ones blocked for everyone. Use a schedule below to block them only at some times.'),
    gsvc,
    h('label', { for: 'gsafe' }, 'Safe search'),
    h('select', { id: 'gsafe', name: 'safe' },
      h('option', { value: '', selected: !g.safe_search }, 'Same as the household'),
      h('option', { value: 'on', selected: g.safe_search === 'on' }, 'On for this group'),
      h('option', { value: 'off', selected: g.safe_search === 'off' }, 'Off for this group')),
    h('h3', {}, 'Schedules'),
    h('p', { class: 'muted small' }, 'In ', gs.time_zone, ' time. A schedule that ends before it starts runs overnight.'),
    scheds,
    h('div', { class: 'row mt-s' },
      h('button', { type: 'button', onclick: () => preset({ name: 'Bedtime', days: [0, 1, 2, 3, 4], start: '21:00', end: '07:00', block_all: true }) }, 'Add bedtime'),
      h('button', { type: 'button', onclick: () => preset({ name: 'Homework', days: [1, 2, 3, 4, 5], start: '16:00', end: '18:00', block_all: false, rules: [] }) }, 'Add homework time'),
      h('button', { type: 'button', onclick: () => preset({ name: '', days: [0, 1, 2, 3, 4, 5, 6], start: '12:00', end: '13:00', block_all: true }) }, 'Add other')),
    h('div', { class: 'actions' },
      h('button', { class: 'primary', type: 'submit' }, 'Save'),
      h('button', { type: 'button', onclick: () => dlg.close() }, 'Cancel')),
  ], async (f) => {
    const body = {
      name: val(f, 'name').trim(), ...glists.read(), household_rules: f.elements.hrules.checked ? '' : 'off', rules: lines(val(f, 'rules')),
      services: gsvc.read(), safe_search: val(f, 'safe'),
      schedules: [...scheds.children].map(x => x.read()),
      devices: [...f.querySelectorAll('input[name=dev]:checked')].map(i => i.value),
    };
    if (g.id) await api('PUT', '/groups/' + g.id, body);
    else await api('POST', '/groups', body);
    dlg.close();
    route();
  }));
  dlg.classList.add('wide');
}

// ---------- recent queries ----------

const RESULTS = {
  answered: ['Answered', 'ok'], cached: ['From cache', 'ok'], stale: ['From cache (stale)', 'ok'],
  blocked: ['Blocked', 'bad'], local: ['Local name', 'ok'], failed: ['Failed', 'bad'],
};

async function queries(main) {
  const params = hashParams();
  const filter = { client: params.get('client') || '', search: params.get('search') || '', result: params.get('result') || '', risk: ['low', 'medium', 'high'].includes(params.get('risk')) ? params.get('risk') : '', country: /^[A-Za-z]{2}$/.test(params.get('country') || '') ? params.get('country').toUpperCase() : '', range: RANGES[params.get('range')] ? params.get('range') : '24h' };
  const body = h('tbody');
  const more = h('button', { type: 'button', hidden: true }, 'Show older');
  const info = h('p', { class: 'muted small' });
  const nodesNote = h('div');
  let devs = [];
  try { devs = await api('GET', '/devices'); } catch (_) { /* filter still works by IP */ }
  const names = {};
  devs.forEach(d => (d.addrs || []).forEach(a => { if (deviceLabel(d) !== a) names[a] = deviceLabel(d); }));
  devs.forEach(d => (d.client_ids || []).forEach(i => { names['#' + i] = deviceLabel(d); }));

  const setHash = () => {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(filter)) if (v && !(k === 'range' && v === '24h')) q.set(k, v);
    const s = q.toString();
    history.replaceState(null, '', '#/queries' + (s ? '?' + s : ''));
  };
  // useHistory: search each server's saved history (merged), or, when
  // history is off, the recent queries this server holds in memory.
  // paused: the person pressed Pause (or loaded older rows). The list also
  // holds still on its own while they read it (see held()); either way new
  // queries are only counted, and the pill offers to show them.
  let oldest = 0, newest = 0, paused = false, useHistory = true, multi = false, risk = {};
  const row = (e) => {
    const [label, kind] = RESULTS[e.result] || [e.result, ''];
    const why = e.rule ? e.rule + (e.list ? ' (' + e.list + ')' : '') : '';
    const blocked = e.result === 'blocked';
    return h('tr', {},
      h('td', { class: 'nowrap small', title: fmtTime(e.time) }, new Date(e.time).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })),
      h('td', { class: 'small' }, (e.client_id && names['#' + e.client_id]) ? [names['#' + e.client_id], h('div', { class: 'muted mono' }, e.client + ' · ID ' + e.client_id)]
        : names[e.client] ? [names[e.client], h('div', { class: 'muted mono' }, e.client)] : h('span', { class: 'mono' }, e.client),
        multi && e.node ? h('div', { class: 'muted' }, 'via ', e.node) : null),
      h('td', {}, can('dashboard.view') && useHistory ? h('button', { class: 'link mono', type: 'button', onclick: () => domainDialog(e.name, filter.range === '1h' ? '24h' : filter.range) }, e.name) : h('span', { class: 'mono' }, e.name),
        ' ', h('span', { class: 'muted small' }, e.type), ' ', riskBadge(risk[e.name], true),
        risk[e.name] && useHistory ? [' ', h('button', { class: 'link small', type: 'button', title: 'Guess which app or site made this lookup', onclick: () => analyzeDialog(e.name, [{ key: e.client, label: names[e.client] || e.client }], e.t) }, 'Analyze')] : null,
        (e.ips || []).length || (e.cnames || []).length ? h('div', { class: 'muted small mono', title: (e.cnames || []).concat(e.ips || []).join('\n') },
          (e.cnames || []).length ? '\u2192 ' + e.cnames[e.cnames.length - 1] + ' ' : '', (e.ips || []).slice(0, 2).join(', '), (e.ips || []).length > 2 ? ' +' + ((e.ips.length) - 2) : '',
          e.country ? h('span', { class: 'ql-cc', title: 'Address in ' + countryName(e.country) + ' (location data by DB-IP)' }, ' · ', flag(e.country), ' ', e.country) : null) : null),
      h('td', {}, h('span', { class: 'badge ' + kind, title: why || (e.upstream ? 'Answered by ' + upstreamLabel(e.upstream) : null) }, label, e.allowed ? ' · allowed' : ''),
        why ? h('div', { class: 'muted small' }, why) : null),
      can('domains.allowblock') ? h('td', { class: 'nowrap' }, h('button', { class: 'link', onclick: async (ev) => {
        const action = blocked ? 'allow' : 'block';
        try { await api('POST', '/domains', { domain: e.name, action }); ev.target.replaceWith(h('span', { class: 'small muted' }, blocked ? 'Allowed' : 'Blocked')); acted = Date.now() + 15000; }
        catch (err) { toast(err.message, 'err'); }
      } }, blocked ? 'Allow' : 'Block')) : null);
  };
  const qs = (extra) => {
    const u = new URLSearchParams({ limit: '100' });
    for (const [k, v] of Object.entries(filter)) if (v && (useHistory || (k !== 'range' && k !== 'risk' && k !== 'country'))) u.set(k, v);
    for (const [k, v] of Object.entries(extra || {})) u.set(k, v);
    return u;
  };
  const q = async (extra) => {
    if (useHistory) {
      const r = await api('GET', '/analytics/queries?' + qs(extra));
      if (r.detail) {
        multi = (r.nodes || []).length > 1;
        r.device_names && Object.entries(r.device_names).forEach(([k, v]) => { if (v && v !== k && !names[k]) names[k] = v; });
        fill(nodesNote, coverage(r.nodes));
        Object.assign(risk, r.risk || {});
        return r;
      }
      useHistory = false;
      rangeSel.hidden = true;
      if (riskSel) riskSel.hidden = true;
      ccSel.hidden = true;
      if (exportBtn) exportBtn.hidden = true;
    }
    return api('GET', '/queries?' + qs(extra));
  };
  const cursor = (e) => (useHistory ? e.t : e.id);
  const load = async () => {
    let r;
    try { r = await q(); } catch (e) { info.replaceChildren(msg('err', e.message)); return; }
    body.replaceChildren(...r.queries.map(row));
    oldest = r.queries.length ? cursor(r.queries[r.queries.length - 1]) : 0;
    newest = r.queries.length ? cursor(r.queries[0]) : 0;
    waiting = 0;
    status();
    more.hidden = r.queries.length < 100;
    info.textContent = !r.queries.length ? '' : useHistory
      ? 'Newest first, from every server’s saved history.'
      : 'Newest first. Query history is off, so this shows the most recent ' + fmtNum(r.capacity) + ' queries this server has seen since it started.';
    if (!r.queries.length) body.append(h('tr', {}, h('td', { colspan: 5, class: 'muted' }, ['client', 'search', 'result', 'risk', 'country'].some(k => filter[k]) ? 'Nothing matches.' : 'No queries yet.')));
  };
  more.addEventListener('click', async () => {
    paused = true;
    status();
    try {
      const r = await q({ before: String(oldest) });
      r.queries.forEach(e => body.append(row(e)));
      if (r.queries.length) oldest = cursor(r.queries[r.queries.length - 1]);
      more.hidden = r.queries.length < 100;
    } catch (e) { toast(e.message, 'err'); }
  });

  // Live updates. The list holds still while the mouse is over it, while
  // the person has scrolled down into it, has text selected or a row
  // focused, or just pressed Allow/Block (so the note stays put).
  let hover = false, acted = 0, waiting = 0;
  const card = h('div', { class: 'card ql-card' });
  const held = () => hover || acted > Date.now() || card.matches(':focus-within') && document.activeElement.matches(':focus-visible')
    || card.getBoundingClientRect().top < -40
    || (() => { const sel = document.getSelection(); return sel && !sel.isCollapsed && card.contains(sel.anchorNode); })();
  card.addEventListener('pointerenter', (ev) => { if (ev.pointerType === 'mouse') hover = true; status(); });
  card.addEventListener('pointerleave', () => { hover = false; status(); });
  const liveDot = h('span', { class: 'dot' });
  const liveText = h('span');
  const livePill = h('span', { class: 'pill ql-live', 'aria-live': 'polite' }, liveDot, liveText);
  const pauseBtn = h('button', { type: 'button', class: 'small ql-pause', onclick: () => {
    paused = !paused;
    if (!paused) load(); else status();
  } });
  const newPill = h('button', { type: 'button', class: 'ql-new', hidden: true, onclick: () => {
    paused = false; hover = false; acted = 0;
    card.scrollIntoView({ block: 'start', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
    load();
  } });
  function status() {
    const h0 = !paused && held();
    livePill.className = 'pill ql-live ' + (paused ? 'warn' : h0 ? '' : 'ok');
    liveText.textContent = paused ? 'Paused' : h0 ? 'Held while you read' : 'Live';
    livePill.title = paused ? 'New queries are counted but not shown until you resume.'
      : h0 ? 'The list holds still while your mouse is over it, you’ve scrolled down, or text is selected. It carries on when you’re done.'
      : 'New queries appear every few seconds.';
    pauseBtn.replaceChildren(h('span', { class: 'ql-ico', 'aria-hidden': 'true' }, paused ? '\u25B6' : '\u275A\u275A'), paused ? 'Resume' : 'Pause');
    pauseBtn.setAttribute('aria-pressed', paused ? 'true' : 'false');
    newPill.hidden = !waiting;
    if (waiting) newPill.replaceChildren(h('span', { class: 'dot' }), (waiting >= 100 ? '100+' : fmtNum(waiting)) + ' new ' + (waiting === 1 ? 'query' : 'queries'), h('b', {}, 'Show'));
  }
  // count() asks for the newest page and counts what's newer than the top row.
  const count = async () => {
    let r;
    try { r = await q(); } catch (_) { return; }
    let n = 0;
    for (const e of r.queries) { if (cursor(e) > newest) n++; else break; }
    waiting = n;
    status();
  };
  const tick = () => {
    if (document.hidden || document.querySelector('dialog[open]')) return;
    if (paused || held()) count(); else load();
  };
  let scrollT = null;
  const onScroll = () => { if (!card.isConnected) { removeEventListener('scroll', onScroll); return; } clearTimeout(scrollT); scrollT = setTimeout(status, 120); };
  addEventListener('scroll', onScroll, { passive: true });

  const devOpts = deviceOptions(devs, 'All devices');
  if (filter.client && !devOpts.some(o => o.value === filter.client)) devOpts.push({ value: filter.client, label: filter.client });
  const devSel = combo({ label: 'Device', placeholder: 'All devices', options: devOpts, value: filter.client, class: 'dev',
    onchange: (v) => { filter.client = v; setHash(); load(); } });
  let debounce = null;
  const runSearch = (v) => { clearTimeout(debounce); debounce = setTimeout(() => { if (filter.search === v) return; filter.search = v; setHash(); load(); }, 250); };
  const search = combo({ label: 'Search domains', placeholder: 'Search domains', free: true, value: filter.search, options: [], oninput: runSearch, onchange: runSearch });
  // Suggest the domains seen most in the period, so part of a name, or its
  // letters in order, finds them.
  if (can('dashboard.view')) Promise.all(['domains', 'blocked'].map(by => api('GET', '/analytics/top?by=' + by + '&range=' + (filter.range === '1h' ? '24h' : filter.range) + '&limit=200').catch(() => null)))
    .then(rs => {
      const seen = new Set(), opts = [];
      rs.forEach((r, i) => ((r && r.rows) || []).forEach(x => { if (!seen.has(x.key)) { seen.add(x.key); opts.push({ value: x.key, label: x.key, detail: i ? 'blocked' : '' }); } }));
      search.setOptions(opts);
    });
  const resSel = h('select', { name: 'result', 'aria-label': 'Result', onchange: (ev) => { filter.result = ev.target.value; setHash(); load(); } },
    h('option', { value: '' }, 'All results'),
    h('option', { value: 'blocked', selected: filter.result === 'blocked' }, 'Blocked'),
    h('option', { value: 'allowed', selected: filter.result === 'allowed' }, 'Allowed by a rule'),
    h('option', { value: 'cached', selected: filter.result === 'cached' }, 'From cache'),
    h('option', { value: 'failed', selected: filter.result === 'failed' }, 'Failed'));
  const riskSel = can('dashboard.view') ? h('select', { name: 'risk', 'aria-label': 'Risk', onchange: (ev) => { filter.risk = ev.target.value; setHash(); load(); } },
    h('option', { value: '' }, 'Any risk'),
    h('option', { value: 'low', selected: filter.risk === 'low' }, 'Low risk and above'),
    h('option', { value: 'medium', selected: filter.risk === 'medium' }, 'Medium risk and above'),
    h('option', { value: 'high', selected: filter.risk === 'high' }, 'High risk only')) : null;
  // Countries answers pointed to, when location data is on: those seen in
  // the period, busiest first.
  const ccSel = h('select', { name: 'country', 'aria-label': 'Country', hidden: !filter.country, onchange: (ev) => { filter.country = ev.target.value; setHash(); load(); } },
    h('option', { value: '' }, 'Any country'),
    filter.country ? h('option', { value: filter.country, selected: true }, flag(filter.country) + ' ' + countryName(filter.country)) : null);
  if (can('dashboard.view')) api('GET', '/analytics/top?by=countries&limit=250&range=' + (filter.range === '1h' ? '24h' : filter.range)).then(r => {
    const rows = (r && r.rows) || [];
    if (!rows.length) return;
    rows.filter(x => x.key !== filter.country).map(x => ({ cc: x.key, name: countryName(x.key) })).sort((a, b) => a.name.localeCompare(b.name))
      .forEach(x => ccSel.append(h('option', { value: x.cc }, flag(x.cc) + ' ' + x.name)));
    ccSel.hidden = !useHistory;
  }).catch(() => {});
  const rangeSel = rangeSeg(Object.keys(RANGES), filter.range, (k) => { filter.range = k; setHash(); load(); });
  const exportBtn = can('data.export') ? h('button', { type: 'button', onclick: async () => {
    try { await fetchFile('GET', '/analytics/export?' + qs({ limit: '50000' })); } catch (e) { toast(e.message, 'err'); }
  } }, 'Export CSV') : null;

  card.append(h('div', { class: 'scroll' }, h('table', {},
    h('thead', {}, h('tr', {}, h('th', {}, 'Time'), h('th', {}, 'Device'), h('th', {}, 'Domain'), h('th', {}, 'Result'), can('domains.allowblock') ? h('th', {}) : null)),
    body)));
  page(main, 'Query log',
    h('div', { class: 'row' }, devSel, search, resSel, riskSel, ccSel, rangeSel, exportBtn, h('div', { class: 'ql-ctl' }, livePill, pauseBtn)),
    nodesNote, info,
    h('div', { class: 'ql-new-wrap' }, newPill),
    card, h('div', { class: 'actions' }, more));
  await load();
  timer = setInterval(tick, 3000);
}

// ---------- analytics ----------

const RANGES = { '1h': 'Last hour', '24h': 'Last 24 hours', '7d': 'Last 7 days', '30d': 'Last 30 days', '90d': 'Last 90 days' };

// rangeSeg is the one period picker every page uses: short buttons
// (24h, 7d) with the long name as a tooltip. pick gets the chosen key.
function rangeSeg(keys, current, pick) {
  const seg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Period' }, keys.map(k =>
    h('button', { type: 'button', title: RANGES[k], 'aria-pressed': String(k === current), onclick: (ev) => {
      seg.querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', String(b === ev.currentTarget)));
      pick(k);
    } }, k)));
  return seg;
}

function svg(tag, attrs, ...kids) {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined) el.setAttribute(k, v);
  kids.flat().forEach(k => k && el.append(k));
  return el;
}

// bucketLabel formats a bucket start for the chart's axis and tooltip.
function bucketLabel(t, step, long) {
  const d = new Date(t * 1000);
  if (step >= 86400) return d.toLocaleDateString([], { month: 'short', day: 'numeric' });
  if (step >= 3600 && (long || step > 3600)) return d.toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit' });
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

// queryChart draws queries over time. opts.risky (bucket start -> count)
// marks the buckets where a high-risk domain got an answer.
function queryChart(sum, opts) {
  const risky = (opts && opts.risky) || new Map();
  const step = sum.step;
  const from = Math.floor(new Date(sum.from).getTime() / 1000), to = Math.floor(new Date(sum.to).getTime() / 1000);
  const byT = new Map(sum.series.map(p => [p.t, p]));
  // Fill empty buckets so gaps show as gaps.
  const first = sum.series.length ? Math.min(sum.series[0].t, from - ((from % step) + step) % step) : from;
  const pts = [];
  for (let t = first; t < to; t += step) pts.push(byT.get(t) || { t, total: 0, blocked: 0 });
  if (!pts.length) return null;
  const W = 720, H = 180, padL = 44, padB = 22, padT = 8;
  const maxV = Math.max(1, ...pts.map(p => p.total));
  const nice = (() => { const m = Math.pow(10, Math.floor(Math.log10(maxV))); return Math.ceil(maxV / m) * m; })();
  const y = (v) => padT + (H - padT - padB) * (1 - v / nice);
  const bw = (W - padL) / pts.length;
  const barW = Math.max(1, Math.min(28, bw - 2));
  const tip = h('div', { class: 'chart-tip', hidden: true });
  const g = [];
  [0, 0.5, 1].forEach(f => {
    const v = Math.round(nice * f);
    g.push(svg('line', { x1: padL, x2: W, y1: y(v), y2: y(v), class: 'grid-line' }));
    g.push(svg('text', { x: padL - 6, y: y(v) + 4, 'text-anchor': 'end', class: 'axis' }, document.createTextNode(fmtNum(v))));
  });
  const every = Math.ceil(pts.length / 6);
  pts.forEach((p, i) => {
    const x = padL + i * bw + (bw - barW) / 2;
    const allowed = p.total - p.blocked;
    const cached = Math.min(allowed, p.cached || 0);
    const r = Math.min(3, barW / 2);
    const yB = y(p.total);
    // Stacked from the bottom: from the cache, other allowed, blocked.
    let base = 0;
    [[cached, 'bar-cached'], [allowed - cached, 'bar-allowed'], [p.blocked, 'bar-blocked']].forEach(([v, cls]) => {
      if (v <= 0) return;
      const top = y(base + v), bottom = y(base);
      g.push(svg('rect', { x, y: top, width: barW, height: Math.max(1, bottom - top - (base > 0 ? 2 : 0)), rx: r, class: cls }));
      base += v;
    });
    const rn = risky.get(p.t);
    if (rn) g.push(svg('circle', { cx: x + barW / 2, cy: Math.max(4, yB - 6), r: 3.5, class: 'risk-dot' }));
    if (i % every === 0) g.push(svg('text', { x: x + barW / 2, y: H - 6, 'text-anchor': 'middle', class: 'axis' }, document.createTextNode(bucketLabel(p.t, step))));
    const hit = svg('rect', { x: padL + i * bw, y: 0, width: bw, height: H - padB, class: 'hit' });
    const show = () => {
      const pct = (v) => p.total ? ' (' + (100 * v / p.total).toFixed(1) + '%)' : '';
      fill(tip, h('b', {}, bucketLabel(p.t, step, true)), h('div', {}, fmtNum(p.total), ' queries'),
        h('div', {}, h('span', { class: 'key cached' }), fmtNum(cached), ' allowed from cache', pct(cached)),
        h('div', {}, h('span', { class: 'key allowed' }), fmtNum(allowed - cached), ' allowed, looked up', pct(allowed - cached)),
        h('div', {}, h('span', { class: 'key blocked' }), fmtNum(p.blocked), ' blocked', pct(p.blocked)),
        rn ? h('div', {}, h('span', { class: 'key risk' }), fmtNum(rn), ' risky ', rn === 1 ? 'answer' : 'answers') : null,
        p.total ? h('div', { class: 'muted' }, (p.ms_sum / p.total).toFixed(1), ' ms average') : null);
      tip.hidden = false;
      const left = ((padL + i * bw + bw / 2) / W) * 100;
      tip.style.left = Math.min(80, Math.max(5, left)) + '%';
    };
    hit.addEventListener('mouseenter', show);
    hit.addEventListener('focus', show);
    hit.addEventListener('mouseleave', () => { tip.hidden = true; });
    g.push(hit);
  });
  const chart = svg('svg', { viewBox: `0 0 ${W} ${H}`, class: 'chart', role: 'img', 'aria-label': 'Queries over time: allowed from cache, allowed and blocked' }, g);
  const table = h('details', { class: 'small' }, h('summary', { class: 'muted' }, 'Show as a table'),
    h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Time'), h('th', {}, 'Queries'), h('th', {}, 'From cache'), h('th', {}, 'Blocked'))),
      h('tbody', {}, pts.filter(p => p.total).map(p => h('tr', {}, h('td', {}, bucketLabel(p.t, step, true)), h('td', {}, fmtNum(p.total)), h('td', {}, fmtNum(p.cached || 0)), h('td', {}, fmtNum(p.blocked))))))));
  return h('div', {},
    h('div', { class: 'legend small' }, h('span', {}, h('span', { class: 'key cached' }), 'Allowed from cache'), h('span', {}, h('span', { class: 'key allowed' }), 'Allowed, looked up'), h('span', {}, h('span', { class: 'key blocked' }), 'Blocked'),
      risky.size ? h('span', {}, h('span', { class: 'key risk' }), 'A risky domain got through') : null),
    h('div', { class: 'chart-wrap' }, chart, tip), table);
}

// coverage says which servers' history is included.
function coverage(nodes) {
  if (!nodes || nodes.length < 2 && nodes.every(n => n.ok)) return null;
  const missing = nodes.filter(n => !n.ok);
  if (!missing.length) return h('p', { class: 'muted small' }, 'Includes history from ', nodes.map(n => n.name).join(', '), '.');
  return msg('warn', 'Not included: ' + missing.map(n => n.name + ' (' + (n.error || 'no answer') + ')').join(', ') +
    '. Each server keeps its own history, so its queries are missing until it is back.');
}

// domainButton blocks or allows a domain in one click, based on how it is
// treated now, and offers Undo for the owner's own rule.
function domainButton(name, now) {
  if (!can('domains.allowblock')) return null;
  const action = now && now.custom ? 'clear' : (now && now.blocked ? 'allow' : 'block');
  const label = { clear: now && now.blocked ? 'Unblock' : 'Undo allow', allow: 'Allow', block: 'Block' }[action];
  return h('button', { class: 'link', type: 'button', onclick: async (ev) => {
    ev.stopPropagation();
    try {
      await api('POST', '/domains', { domain: name, action });
      ev.target.replaceWith(h('span', { class: 'small muted' }, { clear: 'Rule removed', allow: 'Allowed', block: 'Blocked' }[action]));
    } catch (e) { toast(e.message, 'err'); }
  } }, label);
}

function caughtBy(r) {
  if (!r.list && !r.rule) return null;
  return h('div', { class: 'muted small' }, 'Caught by ', r.rule ? h('code', {}, r.rule) : null, r.list ? [' on ', r.list === 'Custom rules' ? 'your custom rules' : r.list] : null);
}

// bar is a thin meter under a top-list row, scaled to the list's first row.
// riskBadge marks a medium or high risk domain (and, with low, a low
// one); its title says why.
function riskBadge(r, low) {
  if (!r || !r.score || !r.level || (r.level === 'low' && !low)) return null;
  if (r.level === 'low') return h('span', { class: 'badge risk-low', title: (r.reasons || []).join('; ') }, 'Low risk ', r.score);
  return h('span', { class: 'badge risk-' + r.level, title: (r.reasons || []).join('; ') }, r.level === 'high' ? 'High risk' : 'Risky', ' ', r.score);
}

function typeLine(t) {
  if (!t) return null;
  const other = t.category === 'Other';
  return h('div', { class: 'muted small' }, other && t.company ? t.company : [t.category, t.company ? ' \u00b7 ' + t.company : '']);
}

function bar(part, top, blocked) {
  const s = h('span');
  s.style.width = (top ? Math.max(1, 100 * part / top) : 0) + '%';
  return h('div', { class: 'meter' + (blocked ? ' blocked' : ''), 'aria-hidden': 'true' }, s);
}

// analyzeDialog guesses which app or site made a device look a (risky)
// domain up, from the device's other lookups around the same time.
// devices: [{key, label}] to choose from; t: the lookup (unix µs), or
// the latest one.
async function analyzeDialog(name, devices, t) {
  const body = h('div', {}, h('p', { class: 'muted' }, 'Looking at nearby lookups…'));
  const d = dialog('Where did this come from?', [body, h('div', { class: 'actions' }, h('button', { type: 'button', onclick: () => d.close() }, 'Close'))]);
  d.classList.add('wide');
  let dev = devices[0];
  const load = async () => {
    fill(body, h('p', { class: 'muted' }, 'Looking at nearby lookups…'));
    let r;
    const u = new URLSearchParams({ name, client: dev.key });
    if (t) u.set('t', String(t));
    try { r = await api('GET', '/analytics/analyze?' + u); } catch (e) { fill(body, msg('err', e.message)); return; }
    const who = r.device || dev.label;
    const pick = devices.length > 1 ? h('select', { 'aria-label': 'Device', onchange: (ev) => { dev = devices[ev.target.selectedIndex]; t = 0; load(); } },
      devices.map(x => h('option', { selected: x === dev }, x.label))) : null;
    const when = r.t ? new Date(r.t / 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '';
    const off = (s) => s === 0 ? '0 s' : (s > 0 ? '+' : '−') + Math.abs(s) + ' s';
    const guess = (g) => h('div', { class: 'att' },
      h('div', {}, h('span', { class: 'badge' + (g.confidence === 'likely' ? ' ok' : '') }, g.confidence === 'likely' ? 'Likely' : 'Possible')),
      h('div', { class: 'grow' }, h('b', {}, g.label), g.category ? h('span', { class: 'muted small' }, ' · ', g.category) : null,
        h('div', { class: 'small' }, g.reasons.join(' · ')),
        h('div', { class: 'muted small mono' }, g.domains.map(x => x.name).join(', '))));
    const empty = !r.detail ? 'This server doesn’t keep individual queries, so there’s nothing to compare.'
      : !r.lookups && !r.t ? who + ' hasn’t looked this up in the last day.'
        : 'Nothing else was looked up near it, which usually means an app or service working in the background.';
    fill(body,
      h('p', {}, h('span', { class: 'mono' }, name), ' ', pick ? ['from ', pick] : ['from ', h('b', {}, who)], when ? [' at ', when] : null),
      h('p', { class: 'muted small' }, 'Based on what the same device looked up in the minute either side', r.moments > 1 ? ', at ' + r.moments + ' of the times it asked' : '', '. A guess from timing, not proof.'),
      r.service ? h('p', { class: 'small' }, 'This domain is known to belong to ', h('b', {}, r.service.service), r.service.name && r.service.name !== 'Other' ? ' (' + r.service.name + ')' : '', '.')
        : r.owner && r.owner.company ? h('p', { class: 'small' }, 'This domain is run by ', h('b', {}, r.owner.company), r.owner.category && r.owner.category !== 'Other' ? ' (' + r.owner.category + ')' : '', '.') : null,
      r.period ? h('p', { class: 'small' }, who, ' looks this up ', fmtEvery(r.period), ' (', plural(r.lookups, 'time', 'times'), ' in the last day), so it’s probably an installed app checking in, not something being opened.') : null,
      h('h3', {}, 'Best guess'),
      r.guesses.length ? h('div', { class: 'atts' }, r.guesses.map(guess)) : h('p', { class: 'muted' }, empty),
      r.companions.length ? h('p', { class: 'small' }, 'Also nearby: ', r.companions.map((c, i) => [i ? ', ' : '', c.label, h('span', { class: 'muted' }, ' (', c.category, ')')]),
        h('span', { class: 'muted' }, '. These are things an app or page loads, so they hint at what kind it is.')) : null,
      r.timeline.length ? h('details', { class: 'small' }, h('summary', {}, 'All lookups in that minute either side (', fmtNum(r.timeline.length), ')'),
        h('div', { class: 'scroll' }, h('table', { class: 'an-time' }, h('tbody', {}, r.timeline.map(x => {
          const [label, kind] = RESULTS[x.result] || [x.result, ''];
          return h('tr', { class: x.target ? 'hl' : '' }, h('td', { class: 'num nowrap' }, off(x.dt)),
            h('td', {}, h('button', { class: 'link mono', type: 'button', onclick: () => domainDialog(x.name, '24h') }, x.name), ' ', riskBadge(x.risk, true),
              h('span', { class: 'muted' }, ' ', x.types.join(', '), x.group && !x.name.endsWith(x.group) ? ' · ' + x.group : '')),
            h('td', { class: 'nowrap' }, h('span', { class: 'badge ' + kind }, label)));
        }))))) : null,
      coverage(r.nodes));
  };
  load();
}

// riskParts shows the arithmetic behind a score, as a small table.
function riskParts(risk) {
  const parts = risk.parts || [];
  if (!parts.length) return null;
  return h('details', { class: 'small parts' }, h('summary', {}, 'How ', risk.score, ' adds up'),
    h('table', {}, h('tbody', {}, parts.map(p => h('tr', {}, h('td', {}, p.what, p.note ? h('div', { class: 'muted' }, p.note) : null), h('td', { class: 'num' }, (p.points > 0 ? '+' : p.points < 0 ? '−' : '') + Math.abs(p.points)))),
      h('tr', { class: 'total' }, h('td', {}, 'Score'), h('td', { class: 'num' }, risk.score)))));
}

// scoringGuide explains how risk scores are worked out, from the scoring
// in force, so it always matches what DNServ does.
async function scoringGuide() {
  const body = h('div', {}, h('p', { class: 'muted' }, 'Loading…'));
  const d = dialog('How risk scores work', [body, h('div', { class: 'actions' },
    can('lists.manage') ? h('button', { class: 'primary', type: 'button', onclick: () => { d.close(); scoringTune(); } }, 'Tune scoring') : null,
    h('button', { type: 'button', onclick: () => d.close() }, 'Close'))]);
  d.classList.add('wide');
  let g;
  try { g = await api('GET', '/analytics/scoring'); } catch (e) { fill(body, msg('err', e.message)); return; }
  const sc = g.scoring;
  const pts = (n) => h('b', {}, '+', n);
  const domainFeeds = g.sources.filter(x => x.kind === 'domains'), ipFeeds = g.sources.filter(x => x.kind === 'addresses');
  const feedTable = (rows) => h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Source'), h('th', {}, 'Points'), h('th', {}, 'Entries'))),
    h('tbody', {}, rows.map(x => h('tr', {}, h('td', {}, x.name), h('td', {}, sc.feeds[x.id] ? sc.feeds[x.id] : h('span', { class: 'muted' }, 'ignored')), h('td', {}, x.ok ? fmtNum(x.entries) : h('span', { class: 'muted' }, 'not loaded')))))));
  fill(body,
    g.tuned ? msg('warn', ['Your own scoring is in use; the numbers below are yours. ', can('lists.manage') ? h('button', { class: 'link', type: 'button', onclick: () => { d.close(); scoringTune(); } }, 'Change or reset it') : null]) : null,
    !g.enabled ? msg('warn', 'Threat feeds are off (System → Risk scoring), so only the name checks count.') : null,
    h('p', {}, 'Every domain your devices look up gets a score from 0 to 100, from public threat lists and a few checks on the name itself. The lists are downloaded and matched on your own servers, so your lookups are never sent to them. ',
      h('b', {}, 'Scores never block anything'), '; they decide what the Dashboard, Analytics and the Query log point out.'),
    h('p', { class: 'muted' }, 'There is no standard formula for this. The points are DNServ’s judgment of how much each source can be trusted, and you can change them.'),
    h('h3', {}, 'Risk levels'),
    h('div', { class: 'levels' },
      h('div', {}, h('span', { class: 'badge risk-low' }, 'Low'), ' 1–', sc.medium - 1),
      h('div', {}, h('span', { class: 'badge risk-medium' }, 'Medium'), ' ', sc.medium, '–', sc.high - 1),
      h('div', {}, h('span', { class: 'badge risk-high' }, 'High'), ' ', sc.high, '–100')),
    h('p', { class: 'small muted' }, 'High-risk domains that get an answer appear under Needs attention on the Dashboard. Trusted domains always score 0 (', fmtNum(g.trusted), ' so far).'),
    h('h3', {}, 'How the points add up'),
    h('ol', {},
      h('li', {}, 'The strongest list that has the domain sets the score (its points below). Lists that cover a whole site count for its subdomains too.'),
      h('li', {}, 'Each further list that also has it adds ', pts(sc.corroboration), '.'),
      h('li', {}, 'Name checks add their points: at most ', pts(sc.name_cap), ' on their own (so a name alone reaches ', levelName(sc.name_cap, sc), ' at most), and at most ', pts(sc.name_cap_listed), ' on top of a list. Domains of companies in AdGuard’s companies database skip the name checks.'),
      h('li', {}, 'The total is capped at 100.')),
    h('p', { class: 'small muted' }, 'Every domain’s details show this arithmetic for that domain.'),
    h('h3', {}, 'Threat lists (domains)'), feedTable(domainFeeds),
    h('h3', {}, 'What a domain answered with'),
    h('p', {}, 'When history is saved, each answer is checked too. A domain that answers with an address on one of these lists, or is an alias (CNAME) for a Medium-or-higher domain, gets that score if it is higher. These are scored as lookups happen, so a change to their points applies to new lookups.'),
    feedTable(ipFeeds),
    h('h3', {}, 'Name checks'),
    h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Check'), h('th', {}, 'Points'), h('th', {}, 'What it looks for'))),
      h('tbody', {}, g.names.map(n => h('tr', {}, h('td', {}, n.name), h('td', {}, sc.names[n.id] || h('span', { class: 'muted' }, 'off')), h('td', { class: 'small' }, n.detail)))))),
    h('h3', {}, 'Not part of the score'),
    h('p', {}, 'Whether a domain was blocked, which of your blocklists have it, and its type (advertising, analytics and so on) are shown separately. Blocklists block ads and trackers as well as threats, so being blocked doesn’t make a domain risky.'));
}

function levelName(score, sc) { return score >= sc.high ? 'High' : score >= sc.medium ? 'Medium' : score > 0 ? 'Low' : 'nothing'; }

// scoringTune changes the scoring: presets, every number, and a preview
// of what would change on the last 7 days.
async function scoringTune() {
  const body = h('div', {}, h('p', { class: 'muted' }, 'Loading…'));
  const saveBtn = h('button', { class: 'primary', type: 'button', disabled: true }, 'Save');
  const resetBtn = h('button', { type: 'button', hidden: true }, 'Back to defaults');
  const d = dialog('Tune scoring', [body, h('div', { class: 'actions' }, saveBtn, resetBtn, h('button', { type: 'button', onclick: () => d.close() }, 'Cancel'))]);
  d.classList.add('wide');
  let g;
  try { g = await api('GET', '/analytics/scoring'); } catch (e) { fill(body, msg('err', e.message)); return; }
  const draft = JSON.parse(JSON.stringify(g.scoring));
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  resetBtn.hidden = !g.tuned;
  const preview = h('div', { class: 'preview' });
  let timer = null, seq = 0;
  const refresh = () => {
    saveBtn.disabled = same(draft, g.scoring);
    presetRow.querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', String(same(draft, g.presets.find(p => p.id === b.dataset.id).scoring))));
    clearTimeout(timer);
    timer = setTimeout(async () => {
      const my = ++seq;
      if (same(draft, g.scoring)) { fill(preview, h('p', { class: 'muted small' }, 'Change something to see what it would do to the domains seen in the last 7 days.')); return; }
      fill(preview, h('p', { class: 'muted small' }, 'Working out what would change…'));
      let r;
      try { r = await api('POST', '/analytics/scoring/preview', draft); } catch (e) { if (my === seq) fill(preview, msg('err', e.message)); return; }
      if (my !== seq) return;
      const lv = (k) => h('tr', {}, h('td', {}, h('span', { class: 'badge risk-' + k }, k[0].toUpperCase() + k.slice(1))), h('td', { class: 'num' }, fmtNum(r.before[k] || 0)), h('td', { class: 'num' }, fmtNum(r.after[k] || 0)));
      const change = (c) => h('li', {}, h('span', { class: 'mono' }, c.name), ' ', h('span', { class: 'muted' }, (c.from_level || 'clean') + ' ' + c.from + ' → ' + (c.to_level || 'clean') + ' ' + c.to, ' · ', fmtNum(c.queries), ' lookups'));
      fill(preview, h('h3', {}, 'Impact on the last 7 days'),
        h('p', { class: 'small muted' }, fmtNum(r.domains), ' domains seen. Answer checks count as before.'),
        h('table', { class: 'small' }, h('thead', {}, h('tr', {}, h('th', {}, 'Level'), h('th', {}, 'Now'), h('th', {}, 'With this'))), h('tbody', {}, ['high', 'medium', 'low'].map(lv))),
        r.up.length ? [h('h3', {}, 'Would rise (', fmtNum(r.up_total), ')'), h('ul', { class: 'plain small' }, r.up.map(change))] : null,
        r.down.length ? [h('h3', {}, 'Would drop (', fmtNum(r.down_total), ')'), h('ul', { class: 'plain small' }, r.down.map(change))] : null,
        !r.up.length && !r.down.length ? h('p', { class: 'small' }, 'No domain seen lately would change level.') : null);
    }, 350);
  };
  const num = (label, get, set, lo, hi, hint) => {
    const id = 'sc-' + Math.random().toString(36).slice(2, 8);
    const inp = h('input', { id, type: 'number', min: lo, max: hi, step: 1, value: get(), class: 'num-in', oninput: (ev) => {
      const v = Math.max(lo, Math.min(hi, parseInt(ev.target.value, 10) || 0));
      set(v); refresh();
    } });
    inputs.push(() => { inp.value = get(); });
    return h('div', { class: 'tune-row' }, h('label', { for: id }, label, hint ? h('div', { class: 'muted small' }, hint) : null), inp);
  };
  const inputs = [];
  const presetRow = h('div', { class: 'seg presets', role: 'group', 'aria-label': 'Presets' }, g.presets.map(p => h('button', { type: 'button', 'data-id': p.id, title: p.about, onclick: () => {
    Object.assign(draft, JSON.parse(JSON.stringify(p.scoring)));
    inputs.forEach(f => f());
    fill(about, p.about);
    refresh();
  } }, p.label)));
  const about = h('p', { class: 'muted small' }, 'Start from a preset, then change any number.');
  fill(body,
    h('h3', {}, 'Start from a preset'), presetRow, about,
    h('div', { class: 'tune' },
      h('div', {},
        h('h3', {}, 'Risk levels'),
        num('Medium starts at', () => draft.medium, v => { draft.medium = v; }, 2, 98),
        num('High starts at', () => draft.high, v => { draft.high = v; }, 3, 100, 'High-risk domains that get through go under Needs attention.'),
        h('h3', {}, 'How evidence combines'),
        num('Each further list adds', () => draft.corroboration, v => { draft.corroboration = v; }, 0, 30),
        num('Name checks add at most', () => draft.name_cap, v => { draft.name_cap = v; }, 0, 100),
        num('…on top of a list', () => draft.name_cap_listed, v => { draft.name_cap_listed = v; }, 0, 50),
        h('h3', {}, 'Name checks'),
        g.names.map(n => num(n.name, () => draft.names[n.id] || 0, v => { draft.names[n.id] = v; }, 0, 50)),
        h('h3', {}, 'Location'),
        num('Answer in a country you mark', () => draft.country_points || 0, v => { draft.country_points = v; }, 0, 100, 'Set the countries under Risk scoring → Location data.')),
      h('div', {},
        h('h3', {}, 'Threat lists'),
        h('p', { class: 'muted small' }, 'Points when a list has the domain (or, for address lists, what it answered with). 0 ignores a list.'),
        g.sources.map(x => num(x.name, () => draft.feeds[x.id] || 0, v => { draft.feeds[x.id] = v; }, 0, 100)))),
    preview);
  refresh();
  saveBtn.addEventListener('click', async () => {
    if (draft.high <= draft.medium) { toast('High must start above Medium.', 'err'); return; }
    try { await api('PATCH', '/settings', { risk_scoring: draft }); toast('Scoring saved. It applies everywhere right away.'); d.close(); route(); } catch (e) { toast(e.message, 'err'); }
  });
  resetBtn.addEventListener('click', async () => {
    try { await api('POST', '/settings/reset', { fields: ['risk_scoring'] }); toast('Back to the default scoring.'); d.close(); route(); } catch (e) { toast(e.message, 'err'); }
  });
}

async function domainDialog(name, range) {
  const body = h('div', {}, h('p', { class: 'muted' }, 'Loading…'));
  const d = dialog(name, [body, h('div', { class: 'actions' }, h('button', { type: 'button', onclick: () => d.close() }, 'Close'))]);
  d.classList.add('wide');
  let r;
  try { r = await api('GET', '/analytics/domain?' + new URLSearchParams({ name, range })); } catch (e) { fill(body, msg('err', e.message)); return; }
  const c = r.counts || { total: 0, blocked: 0 };
  const now = r.now || {};
  const risky = r.risk && r.risk.score > 0 && can('querylog.view');
  const alsoOn = h('div', {}, h('h3', {}, 'On your lists'), h('p', { class: 'muted small' }, 'Checking your lists\u2026'));
  api('GET', '/analytics/alsoon?' + new URLSearchParams({ name })).then(x => {
    fill(alsoOn, h('h3', {}, 'On your lists'), !x.lists.length ? h('p', { class: 'muted small' }, 'No enabled list has a rule for this domain.')
      : h('ul', { class: 'plain small' }, x.lists.map(l => h('li', {}, l.allowlist ? h('span', { class: 'badge ok' }, 'allow') : h('span', { class: 'badge bad' }, 'block'), ' ', l.list === 'Custom rules' ? 'Your custom rules' : l.list, ' ', h('code', {}, l.rule)))),
      x.partial ? h('p', { class: 'muted small' }, 'Some lists took too long to check.') : null);
  }).catch(e => fill(alsoOn, h('h3', {}, 'On your lists'), msg('err', e.message)));
  const vtBox = h('div', {});
  if (can('domains.allowblock')) api('GET', '/virustotal').then(x => {
    if (!x.configured) return;
    const btn = h('button', { type: 'button', onclick: async () => {
      btn.disabled = true;
      try {
        const v = (await api('POST', '/analytics/virustotal?' + new URLSearchParams({ name }))).report;
        const bad = v.malicious + v.suspicious;
        fill(vtBox, h('h3', {}, 'VirusTotal'), !v.found ? h('p', { class: 'muted small' }, 'VirusTotal has no report for this domain.')
          : h('div', { class: 'msg ' + (v.malicious >= 3 ? 'err' : bad ? 'warn' : 'ok') },
            h('b', {}, bad ? fmtNum(v.malicious) + ' engines say malicious' + (v.suspicious ? ', ' + fmtNum(v.suspicious) + ' suspicious' : '') : 'No engine flags this domain'),
            ' (of ', fmtNum(v.malicious + v.suspicious + v.harmless + v.undetected), '). ',
            v.analyzed ? 'Analyzed ' + ago(v.analyzed) + '. ' : '', h('a', { href: v.link, target: '_blank', rel: 'noopener noreferrer' }, 'Full report')));
      } catch (e) { btn.disabled = false; toast(e.message, 'err'); }
    } }, 'Check on VirusTotal');
    fill(vtBox, h('div', { class: 'actions left' }, btn, h('span', { class: 'muted small' }, 'Sends only this domain name to VirusTotal.')));
  }).catch(() => {});
  fill(body,
    h('p', {}, now.allowed ? ['Allowed now', now.rule ? [' by ', h('code', {}, now.rule)] : null, now.list ? [' (', now.custom ? 'your custom rules' : now.list, ')'] : null]
      : now.blocked ? ['Blocked now by ', h('code', {}, now.rule), ' on ', now.custom ? 'your custom rules' : now.list] : 'Not blocked now.', ' ', domainButton(name, now)),
    r.type ? h('p', {}, r.type.category !== 'Other' ? h('span', { class: 'badge' }, r.type.category) : 'Run by', r.type.company ? [r.type.category !== 'Other' ? ' run by ' : ' ', r.type.url ? h('a', { href: r.type.url, target: '_blank', rel: 'noopener noreferrer' }, r.type.company) : r.type.company] : null) : null,
    r.risk && r.risk.score > 0 ? h('div', { class: 'msg ' + (r.risk.level === 'high' ? 'err' : r.risk.level === 'medium' ? 'warn' : 'ok') },
      h('b', {}, 'Risk ' + r.risk.score + ' of 100' + (r.risk.level ? ' (' + r.risk.level + ')' : '') + '. '), (r.risk.reasons || []).join(' \u00b7 '), ' ',
      riskParts(r.risk), ' ',
      h('button', { class: 'link', type: 'button', onclick: () => scoringGuide() }, 'How scoring works'), ' ',
      can('lists.manage') ? h('button', { class: 'link', type: 'button', onclick: async (ev) => {
        try {
          const cur = (await api('GET', '/settings')).effective.Analytics.TrustedDomains || [];
          await api('PATCH', '/settings', { trusted_domains: cur.concat([name]) });
          ev.target.replaceWith(h('span', { class: 'small' }, 'Trusted. It won\u2019t be marked risky again.'));
        } catch (e) { toast(e.message, 'err'); }
      } }, 'I trust this domain') : null)
      : r.feeds ? h('p', { class: 'muted small' }, h('span', { class: 'dot ok' }), 'Checked against the threat feeds and name checks: nothing found.') : null,
    r.caught_by && !now.blocked ? h('p', { class: 'muted small' }, 'Was last blocked by ', h('code', {}, r.caught_by.rule), ' on ', r.caught_by.list, '.') : null,
    h('div', { class: 'grid' },
      h('div', { class: 'tile' }, h('div', { class: 'label' }, RANGES[range]), h('div', { class: 'value' }, fmtNum(c.total))),
      h('div', { class: 'tile' }, h('div', { class: 'label' }, 'Blocked'), h('div', { class: 'value' }, fmtNum(c.blocked)))),
    r.last_seen ? h('p', { class: 'muted small' }, 'First seen ', fmtTime(r.first_seen), ' · last seen ', fmtTime(r.last_seen)) : null,
    c.total ? queryChart(r) : h('p', { class: 'muted' }, 'No queries for this domain in this period.'),
    r.answers && r.answers.length ? [h('h3', {}, 'Recent answers'), h('ul', { class: 'plain small' }, r.answers.map(a => h('li', { class: 'mono' },
      (a.cnames || []).length ? [(a.cnames || []).join(' \u2192 '), ' \u2192 '] : null, (a.ips || []).join(', ') || h('span', { class: 'muted' }, 'no addresses'))))] : null,
    r.countries && r.countries.length ? h('p', { class: 'small' }, 'Addresses in ', r.countries.map((cc, i) => [i ? ', ' : '', flag(cc), ' ', countryName(cc)]),
      h('span', { class: 'muted' }, '. Where the servers are, which for big sites is often near you. Location data by DB-IP.')) : null,
    alsoOn,
    vtBox,
    r.devices && r.devices.length ? [h('h3', {}, 'Devices that asked'), h('div', { class: 'scroll' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Device'), h('th', {}, 'Queries'), h('th', {}, 'Blocked'), risky ? h('th', {}) : null)),
      h('tbody', {}, r.devices.map(x => h('tr', {},
        h('td', {}, h('a', { href: '#/queries?' + new URLSearchParams({ client: x.device || x.key, search: name }), onclick: () => d.close() }, x.label || x.key)),
        h('td', {}, fmtNum(x.total)), h('td', {}, fmtNum(x.blocked)),
        risky ? h('td', {}, h('button', { class: 'link', type: 'button', title: 'Guess which app or site made this device look it up', onclick: () => analyzeDialog(name, [{ key: x.device || x.key, label: x.label || x.key }]) }, 'Analyze')) : null)))))] : null,
    coverage(r.nodes));
}

// countriesCard lists the countries answers pointed to (location data on).
function countriesCard(rows, range, client) {
  const top = rows[0].total, all = rows.reduce((a, r) => a + r.total, 0);
  return h('div', { class: 'card' }, h('h2', {}, 'Where answers point'),
    h('p', { class: 'muted small' }, 'The country of each answered domain’s address. Big sites usually answer from a server near you, so this is where the servers are, not who runs them. Location data by ',
      h('a', { href: 'https://db-ip.com', target: '_blank', rel: 'noopener' }, 'DB-IP'), '.'),
    h('table', { class: 'top' }, h('tbody', {}, rows.map(r => h('tr', {},
      h('td', {}, h('button', { type: 'button', class: 'link', onclick: () => countryDialog(r.key, range, client) }, flag(r.key), ' ', countryName(r.key)), bar(r.total, top)),
      h('td', { class: 'num' }, fmtNum(r.total), h('div', { class: 'muted small' }, fmtPct(r.total / all))))))));
}

// countryDialog shows a country's busiest domains.
async function countryDialog(cc, range, client) {
  const body = h('div', {}, h('p', { class: 'muted' }, 'Loading…'));
  const d = dialog((flag(cc) + ' ' + countryName(cc)).trim(), [body, h('div', { class: 'actions' },
    can('querylog.view') ? h('button', { type: 'button', onclick: () => { d.close(); location.hash = '#/queries?' + new URLSearchParams({ country: cc, ...(client ? { client } : {}), ...(range === '24h' ? {} : { range }) }); } }, 'Query log') : null,
    h('button', { type: 'button', onclick: () => d.close() }, 'Close'))]);
  let r;
  try { r = await api('GET', '/analytics/top?' + new URLSearchParams({ by: 'allowed', country: cc, range, limit: '25', ...(client ? { client } : {}) })); } catch (e) { fill(body, msg('err', e.message)); return; }
  const top = r.rows.length ? r.rows[0].total : 0;
  fill(body, h('p', { class: 'muted small' }, 'Busiest domains whose addresses are in ', countryName(cc), ', ', RANGES[range].toLowerCase(), '.'),
    !r.rows.length ? h('p', { class: 'muted' }, 'None in this period.') : h('table', { class: 'top' }, h('tbody', {}, r.rows.map(x => h('tr', {},
      h('td', {}, h('button', { class: 'link mono', type: 'button', onclick: () => { d.close(); domainDialog(x.key, range); } }, x.key), ' ', riskBadge(x.risk), typeLine(x.type), bar(x.total, top)),
      h('td', { class: 'num' }, fmtNum(x.total)))))));
}

async function analyticsPage(main) {
  const params = hashParams();
  const st = { range: RANGES[params.get('range')] ? params.get('range') : '24h', client: params.get('client') || '' };
  const perDevice = can('querylog.view');
  const body = h('div', {}, h('p', { class: 'muted' }, 'Loading…'));
  let devs = [];
  if (perDevice) { try { devs = await api('GET', '/devices'); } catch (_) { /* filter still works by IP */ } }
  const setHash = () => {
    const q = new URLSearchParams();
    if (st.range !== '24h') q.set('range', st.range);
    if (st.client) q.set('client', st.client);
    history.replaceState(null, '', '#/analytics' + (q.toString() ? '?' + q : ''));
  };
  const rangeBtns = rangeSeg(Object.keys(RANGES), st.range, (k) => { st.range = k; setHash(); load(); });
  const devSel = perDevice ? combo({ label: 'Device', placeholder: 'All devices', options: deviceOptions(devs, 'All devices'), value: st.client, class: 'dev',
    onchange: (v) => { st.client = v; setHash(); load(); } }) : null;
  page(main, 'Analytics', h('div', { class: 'row' }, rangeBtns, devSel), body);

  const q = (path, extra) => {
    const u = new URLSearchParams({ range: st.range, ...extra });
    if (st.client) u.set('client', st.client);
    return api('GET', '/analytics/' + path + '?' + u);
  };
  const topList = (title, rows, kind) => { const total = rows.length ? rows[0].total : 0; return h('div', { class: 'card' }, h('h2', {}, title),
    !rows.length ? h('p', { class: 'muted' }, 'Nothing yet.') : h('table', { class: 'top' }, h('tbody', {}, rows.map(r => {
      if (kind === 'clients') {
        return h('tr', {}, h('td', {}, h('a', { href: '#/analytics?' + new URLSearchParams({ client: r.device || r.key, range: st.range }) }, r.label || r.addrs[0]),
          r.label ? h('div', { class: 'muted small' }, r.addrs.join(', ')) : null, bar(r.total, total)),
        h('td', { class: 'num' }, fmtNum(r.total), r.blocked ? h('div', { class: 'muted small' }, fmtNum(r.blocked), ' blocked') : null));
      }
      return h('tr', {},
        h('td', {}, h('button', { class: 'link mono', type: 'button', onclick: () => domainDialog(r.key, st.range) }, r.key), ' ', riskBadge(r.risk),
          kind === 'risky' ? h('div', { class: 'small' }, (r.risk.reasons || []).join(' \u00b7 ')) : null,
          kind === 'blocked' ? caughtBy(r) : typeLine(r.type), bar(r.total, total)),
        h('td', { class: 'num' }, fmtNum(r.total)),
        h('td', { class: 'nowrap' }, domainButton(r.key, r.now)));
    })))); };

  const load = async () => {
    let sum, dom, blk, cli, risky, lists, ccs;
    try {
      [sum, dom, blk, cli, risky, lists, ccs] = await Promise.all([q('summary'), q('top', { by: 'allowed', limit: '15' }), q('top', { by: 'blocked', limit: '15' }),
        perDevice && !st.client ? q('top', { by: 'clients', limit: '15' }) : Promise.resolve(null), q('risky', { limit: '1' }), q('top', { by: 'lists', limit: '10' }),
        q('top', { by: 'countries', limit: '12' }).catch(() => null)]);
    } catch (e) { fill(body, msg('err', e.message)); return; }
    const c = sum.counts;
    const pct = (n) => (c.total ? (100 * n / c.total).toFixed(1) + '%' : '—');
    const tile = (label, value, note) => h('div', { class: 'tile' }, h('div', { class: 'label' }, label), h('div', { class: 'value' }, value), note ? h('div', { class: 'muted small' }, note) : null);
    fill(body,
      !sum.stats && !sum.detail ? msg('warn', 'Query history is turned off, so there is nothing to show. ' + (isAdmin() ? 'Turn it on under System → General → Query history.' : 'An admin can turn it on.')) : null,
      coverage(sum.nodes),
      h('div', { class: 'grid' },
        tile('Queries', fmtNum(c.total)),
        tile('Blocked', fmtNum(c.blocked), pct(c.blocked)),
        tile('Answered from cache', c.total - c.blocked - (c.local || 0) > 0 ? fmtPct(c.cached / (c.total - c.blocked - (c.local || 0))) : '—', ['without blocked and local names · ', pct(c.cached), ' of all queries']),
        st.client ? null : tile('Devices', fmtNum(sum.devices)),
        risky.feeds || risky.domains ? h('a', { class: 'tile link-tile', href: '#/security' + (st.range === '24h' ? '' : '?range=' + st.range) }, h('div', { class: 'label' }, 'Risky domains'), h('div', { class: 'value' }, fmtNum(risky.domains)),
          h('div', { class: 'muted small' }, risky.domains ? fmtNum(risky.queries) + ' queries · see Security' : 'none seen')) : null),
      h('div', { class: 'card' }, h('h2', {}, 'Queries over time'), c.total ? queryChart(sum) : h('p', { class: 'muted' }, 'No queries in this period.')),
      (sum.nodes || []).length > 1 ? serversCard(sum, {}) : null,
      h('div', { class: 'cols' }, topList('Top domains', dom.rows, 'domains'), topList('Top blocked', blk.rows, 'blocked')),
      h('div', { class: 'cols' }, cli ? topList('Busiest devices', cli.rows, 'clients') : null, topListsCard(lists.rows, st.range, false)),
      ccs && ccs.rows && ccs.rows.length ? countriesCard(ccs.rows, st.range, st.client) : null,
      perDevice && st.client ? h('p', {}, h('a', { href: '#/queries?client=' + encodeURIComponent(st.client) }, 'See every query from this device')) : null);
  };
  await load();
  timer = setInterval(() => { if (!document.hidden && !document.querySelector('dialog[open]')) load(); }, 30000);
}

// securityPage gathers risk in one place: the verdict and needs-attention
// list (the Dashboard's Security card), every risky domain devices looked
// up, and for admins the way to the scoring and feed settings.
async function securityPage(main) {
  const params = hashParams();
  let range = RANGES[params.get('range')] ? params.get('range') : '24h';
  const secBox = h('div'), riskyBox = h('div');
  const seg = rangeSeg(Object.keys(RANGES), range, (k) => {
    range = k;
    history.replaceState(null, '', '#/security' + (k === '24h' ? '' : '?range=' + k));
    shownHash = location.hash;
    load();
  });
  const admin = can('lists.manage') ? h('div', { class: 'card' }, h('h2', {}, 'How risk is scored'),
    h('p', { class: 'muted' }, 'Domains are scored from public malware and phishing feeds and from how the name looks. A score never blocks anything on its own.'),
    h('div', { class: 'row' },
      h('button', { type: 'button', onclick: scoringGuide }, 'How risk scores work'),
      h('button', { type: 'button', onclick: scoringTune }, 'Tune scoring'),
      h('a', { href: '#/risk', class: 'small' }, 'Threat feeds, trusted domains and keys'))) : null;
  fill(main, h('div', { class: 'page-head' }, h('h1', {}, 'Security'), h('span', { class: 'grow' }), seg), secBox, riskyBox, admin);
  async function load() {
    let sec, risky;
    try {
      [sec, risky] = await Promise.all([api('GET', '/analytics/security?range=' + range),
        api('GET', '/analytics/risky?' + new URLSearchParams({ range, limit: '50' }))]);
    } catch (e) { fill(riskyBox, msg('err', e.message)); return; }
    securityCard(secBox, range, sec, load);
    const rows = risky.rows || [];
    const total = rows.length ? rows[0].total : 0;
    fill(riskyBox, h('div', { class: 'card' }, h('h2', {}, 'Risky domains'),
      !rows.length ? h('p', { class: 'muted' }, risky.feeds === false ? 'Risk scoring is off.' : 'No risky domains in this period.')
        : h('table', { class: 'top' }, h('tbody', {}, rows.map(r => h('tr', {},
          h('td', {}, h('button', { class: 'link mono', type: 'button', onclick: () => domainDialog(r.key, range) }, r.key), ' ', riskBadge(r.risk),
            h('div', { class: 'small' }, ((r.risk && r.risk.reasons) || []).join(' \u00b7 ')), bar(r.total, total)),
          h('td', { class: 'num' }, can('querylog.view') ? h('a', { href: '#/queries?' + new URLSearchParams({ search: r.key, range }) }, fmtNum(r.total)) : fmtNum(r.total)),
          h('td', { class: 'nowrap' }, domainButton(r.key, r.now)))))),
      risky.domains > rows.length ? h('p', { class: 'muted small' }, 'Showing the ' + rows.length + ' riskiest of ' + fmtNum(risky.domains) + '.') : null));
  }
  await load();
  timer = setInterval(() => { if (!document.hidden && !document.querySelector('dialog[open]')) load(); }, 60000);
}

// navSearch is the menu's search box: type a domain or a device. Devices
// that match link to their lookups; a domain can be checked, blocked or
// allowed straight away.
function navSearch() {
  const input = h('input', { type: 'search', name: 'q', placeholder: 'Find a domain or device', 'aria-label': 'Find a domain or device', spellcheck: 'false', autocapitalize: 'off' });
  return h('form', { class: 'nav-search', role: 'search', onsubmit: (ev) => { ev.preventDefault(); const q = input.value.trim(); if (q) { input.value = ''; searchDialog(q); } } }, input);
}

async function searchDialog(q) {
  const devBox = h('div'), domBox = h('div', {}, h('p', { class: 'muted' }, 'Checking…'));
  const d = dialog('Find \u201c' + q + '\u201d', [devBox, domBox, h('div', { class: 'actions' }, h('button', { type: 'button', onclick: () => d.close() }, 'Close'))]);
  const go = (hash) => { d.close(); location.hash = hash; };
  let devs = [];
  try { devs = await api('GET', '/devices'); } catch (_) { /* domains still work */ }
  const hits = devs.map(x => ({ x, score: fuzzyFind(q, [x.name, x.hostname, ...(x.addrs || [])]) })).filter(r => r.score > 0).sort((a, b) => b.score - a.score).slice(0, 5);
  fill(devBox, hits.length ? [h('h3', {}, 'Devices'), h('table', { class: 'top' }, h('tbody', {}, hits.map(({ x }) => h('tr', {},
    h('td', {}, h('b', {}, deviceLabel(x)), deviceLabel(x) !== x.addrs.join(', ') ? h('div', { class: 'muted small' }, x.addrs.join(', ')) : null),
    h('td', { class: 'nowrap' },
      can('querylog.view') ? h('button', { class: 'link', type: 'button', onclick: () => go('#/queries?client=' + encodeURIComponent(x.id || x.addrs[0])) }, 'Lookups') : null, ' ',
      can('dashboard.view') ? h('button', { class: 'link', type: 'button', onclick: () => go('#/traffic?device=' + encodeURIComponent(x.id || x.addrs[0])) }, 'Traffic map') : null)))))] : null);
  // Anything shaped like a name is checked as a domain.
  const name = q.toLowerCase().replace(/^https?:\/\//, '').replace(/[/?#].*$/, '').replace(/\.$/, '');
  if (isIP(name) || !/^[a-z0-9*_-]+(\.[a-z0-9_-]+)+$/.test(name)) {
    fill(domBox, hits.length ? null : h('p', { class: 'muted' }, 'No device matches, and it doesn\u2019t look like a domain name.'));
    return;
  }
  const show = async (note) => {
    let r;
    try { r = await api('GET', '/domains/check?name=' + encodeURIComponent(name)); } catch (e) { fill(domBox, h('h3', {}, 'Domain'), msg('err', e.message)); return; }
    const why = r.rule ? [' by ', h('code', {}, r.rule), ' from ', r.custom ? 'your custom rules' : r.list] : [];
    const act = (action, label) => h('button', { type: 'button', onclick: async () => {
      try { await api('POST', '/domains', { domain: name, action }); show({ block: 'Blocked ', allow: 'Allowed ', clear: 'Removed your rule for ' }[action] + name + '. Applies to its subdomains too.'); } catch (e) { toast(e.message, 'err'); }
    } }, label);
    fill(domBox, h('h3', {}, 'Domain'),
      note ? msg('ok', note) : null,
      msg(r.blocked && !r.allowed ? 'warn' : 'ok', [h('b', {}, r.name), r.allowed ? [' is allowed', why, '.'] : r.blocked ? [' is blocked', why, '.'] : ' is not blocked.']),
      h('div', { class: 'row' },
        can('domains.allowblock') ? [act('block', 'Block'), act('allow', 'Allow'), r.custom ? act('clear', 'Remove rule') : null] : null,
        can('dashboard.view') ? h('button', { type: 'button', onclick: () => { d.close(); domainDialog(name, '24h'); } }, 'Details') : null,
        can('querylog.view') ? h('button', { type: 'button', class: 'link', onclick: () => go('#/queries?search=' + encodeURIComponent(name)) }, 'Who looked it up') : null));
  };
  await show();
}

// securityCard is the Dashboard's security overview, as a security
// product's front page shows it: a verdict for the period, the high-risk
// domains devices got answers for (block, trust or dismiss each), and
// how many were blocked anyway.
let secShowDismissed = false;
function securityCard(box, range, sec, reload) {
  if (!sec) return; // a failed refresh keeps what's shown
  const win = (RANGES[range] || range).toLowerCase();
  if (!sec.feeds) {
    steady(() => box.replaceChildren(h('div', { class: 'card d-security' }, h('h2', {}, 'Security'),
      h('p', { class: 'muted' }, 'Risk scoring is off, so lookups aren’t checked against malware and phishing feeds. ',
        can('lists.manage') ? h('a', { href: '#/risk' }, 'Turn it on in Risk scoring') : 'An admin can turn it on.'))));
    return;
  }
  const active = sec.through.filter(x => !x.dismissed), dismissed = sec.through.length - active.length;
  const who = [...new Set(active.flatMap(x => (x.who || []).map(w => w.label)))];
  const b = sec.blocked, wt = sec.watch;
  const plural = (n, one, many) => fmtNum(n) + ' ' + (n === 1 ? one : many);
  const agoUnix = (t) => ago(new Date(t * 1000).toISOString());
  const meta = [];
  if (active.length && who.length) meta.push('Reached by ' + who.slice(0, 3).join(', ') + (who.length > 3 ? ' +' + (who.length - 3) + ' more' : ''));
  meta.push(plural(b.domains, 'threat', 'threats') + ' blocked automatically' + (b.queries ? ' (' + plural(b.queries, 'lookup', 'lookups') + ')' : ''));
  const verdict = h('div', { class: 'verdict ' + (active.length ? 'bad' : 'good') },
    h('div', { class: 'ic', 'aria-hidden': 'true' }, active.length ? '!' : '✓'),
    h('div', { class: 'grow' },
      h('h2', {}, active.length ? plural(active.length, 'risky domain', 'risky domains') + ' got through in the ' + win : 'All clear: nothing risky got through in the ' + win),
      h('div', { class: 'muted small' }, meta.join(' · '),
        wt.domains ? [' · ', h('a', { href: '#/security' + (range === '24h' ? '' : '?range=' + range) }, plural(wt.domains, 'medium-risk domain', 'medium-risk domains'), ' worth a look')] : null)));
  const warn = [];
  if (sec.needs_key) warn.push(msg('warn', ['URLhaus and ThreatFox aren’t checked until a free abuse.ch key is added. ', can('lists.manage') ? h('a', { href: '#/risk?card=abusech' }, 'Add it in Risk scoring') : null]));
  if (sec.failed && sec.failed.length) warn.push(msg('warn', 'Couldn’t download ' + sec.failed.join(', ') + ', so those aren’t checked.'));
  const act = async (fn) => { try { await fn(); reload(); } catch (e) { toast(e.message, 'err'); } };
  const dismiss = (name, undo) => act(() => api('POST', '/analytics/dismiss', { name, undo }));
  const row = (x) => {
    const shown = x.who || [];
    const actions = [];
    if (x.dismissed) {
      if (can('domains.allowblock')) actions.push(h('button', { type: 'button', onclick: () => dismiss(x.name, true) }, 'Restore'));
    } else {
      if (can('domains.allowblock') && !(x.now && x.now.blocked)) {
        actions.push(h('button', { class: 'danger', type: 'button', title: 'Block it and its subdomains for every device', onclick: async () => {
          if (!(await ask('Block ' + x.name + ' and its subdomains for every device?', 'Block', true))) return;
          act(async () => { await api('POST', '/domains', { domain: x.name, action: 'block' }); await api('POST', '/analytics/dismiss', { name: x.name }); });
        } }, 'Block'));
      }
      if (can('lists.manage')) {
        actions.push(h('button', { type: 'button', title: 'A false alarm: never mark it risky again', onclick: async () => {
          if (!(await ask('Trust ' + x.name + '? It won’t be marked risky again. Filtering doesn’t change.', 'Trust', false))) return;
          act(async () => {
            const cur = (await api('GET', '/settings')).effective.Analytics.TrustedDomains || [];
            await api('PATCH', '/settings', { trusted_domains: cur.concat([x.name]) });
          });
        } }, 'Trust'));
      }
      if (shown.length && can('querylog.view')) actions.push(h('button', { type: 'button', title: 'Guess which app or site made these lookups', onclick: () => analyzeDialog(x.name, shown) }, 'Analyze'));
      if (can('domains.allowblock')) actions.push(h('button', { class: 'icon', type: 'button', 'aria-label': 'Dismiss', title: 'Dismiss until a device reaches it again', onclick: () => dismiss(x.name, false) }, '✕'));
    }
    return h('div', { class: 'att' + (x.dismissed ? ' dim' : '') },
      h('div', {}, riskBadge(x.risk)),
      h('div', { class: 'grow' },
        h('button', { class: 'link mono', type: 'button', onclick: () => domainDialog(x.name, range) }, x.name),
        x.now && x.now.blocked ? h('span', { class: 'badge ok' }, 'blocked now') : null,
        typeLine(x.type),
        h('div', { class: 'small' }, (x.risk.reasons || []).join(' · ')),
        h('div', { class: 'muted small' }, plural(x.passed, 'lookup', 'lookups'), ' got through',
          shown.length ? [' from ', shown.map((w, i) => [i ? ', ' : '', h('a', { href: '#/queries?' + new URLSearchParams({ client: w.key, search: x.name, range }) }, w.label)])] : null,
          x.devices > shown.length && shown.length ? ' +' + (x.devices - shown.length) : '',
          !shown.length ? ' (' + plural(x.devices, 'device', 'devices') + ')' : '',
          ' · last ', agoUnix(x.last), x.blocked ? ' · ' + fmtNum(x.blocked) + ' blocked' : '')),
      actions.length ? h('div', { class: 'acts' }, actions) : null);
  };
  const list = sec.through.filter(x => secShowDismissed || !x.dismissed);
  steady(() => box.replaceChildren(h('div', { class: 'card d-security' }, verdict, warn,
    list.length ? h('div', { class: 'atts' }, h('div', { class: 'row spread' }, h('h3', {}, 'Needs attention'),
      dismissed ? h('button', { class: 'link small', type: 'button', onclick: () => { secShowDismissed = !secShowDismissed; securityCard(box, range, sec, reload); } },
        secShowDismissed ? 'Hide dismissed' : 'Show ' + dismissed + ' dismissed') : null), list.map(row))
      : dismissed ? h('p', { class: 'small' }, h('button', { class: 'link', type: 'button', onclick: () => { secShowDismissed = true; securityCard(box, range, sec, reload); } }, 'Show ' + dismissed + ' dismissed')) : null,
    coverage(sec.nodes))));
}

// dashboardChart is the dashboard's queries-over-time card.
async function dashboardChart(box, range, secP) {
  range = range || '24h';
  let sum, sec;
  try { [sum, sec] = await Promise.all([api('GET', '/analytics/summary?range=' + range), secP || null]); } catch (_) { return; }
  if (!sum.counts || !sum.counts.total) { steady(() => box.replaceChildren()); return; }
  steady(() => box.replaceChildren(h('div', { class: 'card d-chart' },
    h('div', { class: 'row spread' }, h('h2', {}, RANGES[range]), h('a', { href: '#/analytics' + (range === '24h' ? '' : '?range=' + range), class: 'small' }, 'Analytics')),
    h('p', { class: 'muted small' }, fmtNum(sum.counts.total), ' queries, ', fmtNum(sum.counts.blocked), ' blocked, from ', fmtNum(sum.devices), sum.devices === 1 ? ' device.' : ' devices.'),
    queryChart(sum, { risky: new Map(((sec && sec.series) || []).map(p => [p.t, p.n])) }))));
}

// ---------- traffic map ----------

// FLOW_KINDS are the kinds of lookup the traffic map can show or hide.
const FLOW_KINDS = [['internet', 'Internet', 'Sites outside your network, answered from the cache or upstream'], ['internal', 'Internal', 'Local names and reverse lookups of your own addresses'], ['blocked', 'Blocked', 'Blocked lookups']];

// flowColor is a band's color: by how it was answered once it reaches a
// server, by kind of lookup before that.
function flowColor(kind) {
  return { cache: 'var(--s-3)', upstream: 'var(--s-allowed)', blocked: 'var(--s-blocked)', local: 'var(--s-4)', internal: 'var(--s-4)', internet: 'var(--muted)', failed: 'var(--muted)' }[kind] || 'var(--muted)';
}

// dashboardFlow draws the traffic map: devices → DNS servers → how each
// lookup was answered → the services it was for, as bands sized by the
// number of lookups. Kinds of lookup can be hidden; clicking a box
// highlights its bands and offers the matching Query log. Any device can
// be picked from the search box, not just the busiest ones on the map.
// opts.page: the map is the Traffic map page, whose address follows the
// picked device so it can be bookmarked or shared.
async function dashboardFlow(box, range, opts) {
  range = range || '24h';
  opts = opts || {};
  const st = box.flowState || (box.flowState = { group: flowGroup(), open: '', kinds: { internet: true, internal: true, blocked: true }, sel: '', device: null });
  // A refresh while someone is typing in the device search would throw
  // away what they typed, so it waits for the next one.
  const act = document.activeElement;
  if (act && box.contains(act) && act.closest('.combo')) return;
  let data, devs = [];
  // With a device picked, the whole map is just that device's lookups.
  const only = st.device ? '&client=' + encodeURIComponent(st.device.key) : '';
  try {
    [data, devs] = await Promise.all([api('GET', '/analytics/flow?range=' + range + '&group=' + st.group + only + (st.group === 'category' && st.open ? '&open=' + encodeURIComponent(st.open) : '')),
      can('querylog.view') ? flowDevices(box) : []]);
  } catch (_) { return; } // keep the map shown until the next try
  // By country: boxes are named in the browser's language, with a flag.
  (data.nodes || []).forEach(n => { if (n.country) n.label = (flag(n.country) + ' ' + countryName(n.country)).trim(); });
  if (st.group === 'country' && data.group !== 'country') st.group = data.group; // location data off
  const options = deviceOptions(devs, 'All devices');
  if (st.device && st.device.label === st.device.key) {
    // Opened from a link, which carries only the device's id or address.
    const o = options.find(o => o.value === st.device.key);
    if (o) st.device.label = o.label;
  }
  const pageHash = (dev) => {
    const q = new URLSearchParams({ ...(dev ? { device: dev.key } : {}), ...(range === '24h' ? {} : { range }) }).toString();
    return '#/traffic' + (q ? '?' + q : '');
  };
  // A map the user changed (another device, grouping or category) may
  // be shorter than the one before: its card shrinks to fit.
  const focus = (dev) => {
    st.device = dev; st.sel = ''; st.changed = true;
    if (opts.page) { history.replaceState(null, '', pageHash(dev)); shownHash = location.hash; }
    dashboardFlow(box, range, opts);
  };
  if (!data.total && !st.device && !opts.page) { steady(() => box.replaceChildren()); return; }
  const rq = range === '24h' ? '' : 'range=' + range;
  const area = h('div', { class: 'flow-area' });
  const tip = h('div', { class: 'flow-tip', hidden: true });
  const wrap = h('div', { class: 'flow-wrap' }, h('div', { class: 'scroll' }, area), tip);
  // showTip places the hover card next to the pointer, inside the map.
  const showTip = (e, kids) => {
    fill(tip, kids);
    tip.hidden = false;
    const r = wrap.getBoundingClientRect();
    const x = e.clientX - r.left, y = e.clientY - r.top;
    tip.style.left = Math.max(4, Math.min(x + 14, r.width - tip.offsetWidth - 4)) + 'px';
    tip.style.top = Math.max(4, Math.min(y + 14, r.height - tip.offsetHeight - 4)) + 'px';
  };
  const hideTip = () => { tip.hidden = true; };
  const detail = h('div', { class: 'flow-detail' });
  const kindBoxes = FLOW_KINDS.map(([k, label, tip]) => h('label', { class: 'chip', title: tip },
    h('input', { type: 'checkbox', checked: st.kinds[k], onchange: (e) => { st.kinds[k] = e.target.checked; redo(); } }),
    h('span', { class: 'dot flow-k-' + k }), label));
  const groupSeg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Group sites by' }, [['company', 'By company', 'Sites grouped by the company that runs them'], ['category', 'By category', 'Sites grouped by what they are used for: social media, streaming, gaming and so on. Click a category to see its apps and sites.'],
    ...(data.geo ? [['country', 'By country', 'Sites grouped by the country their address is in (location data by DB-IP). Big sites often answer from a server near you, so this shows where the servers are, not who runs them.']] : [])].map(([k, label, title]) =>
    h('button', { type: 'button', title, 'aria-pressed': String(st.group === k), onclick: () => { if (st.group !== k) { st.group = k; st.open = ''; st.sel = ''; st.changed = true; flowGroup(k); dashboardFlow(box, range, opts); } } }, label)));
  // openCat breaks a category into its apps and sites, or ('') puts it back.
  const openCat = (c) => { st.open = c; st.sel = ''; st.changed = true; dashboardFlow(box, range, opts); };
  // The device search: type part of a name or address (letters in order,
  // like the Query log's device filter) to map just that device.
  const picker = data.devices && options.length > 1 ? combo({ options, value: st.device ? st.device.key : '', label: 'Show one device', placeholder: 'Find a device…', class: 'dev flow-pick',
    onchange: (v) => {
      // Out of the search box first, or the redraw would wait for typing to end.
      if (document.activeElement) document.activeElement.blur();
      const o = options.find(o => o.value === v); focus(v ? { key: v, label: o ? o.label : v } : null); } }) : null;
  const card = h('div', { class: 'card d-flow' },
    h('div', { class: 'row spread' }, h('h2', {}, 'Traffic map'),
      h('div', { class: 'row' }, groupSeg, h('button', { type: 'button', class: 'small', title: 'Full screen', onclick: () => {
        if (document.fullscreenElement) document.exitFullscreen(); else if (card.requestFullscreen) card.requestFullscreen();
      } }, 'Full screen'))),
    st.device
      ? h('div', { class: 'msg info row flow-focus' }, h('span', {}, 'Showing only ', h('b', {}, st.device.label), '\u2019s lookups: the servers that answered them, how, and what they were for.'),
        h('span', { class: 'grow' }), opts.page ? null : h('a', { href: pageHash(st.device), class: 'small nowrap' }, 'Open as a page'),
        h('button', { type: 'button', class: 'secondary small', onclick: () => focus(null) }, 'All devices'))
      : h('p', { class: 'muted small' }, 'Where lookups come from, which server answers them, and where they go. ', data.devices ? 'Click a device, or find any device in the search box, to see only its traffic. Click an answer or a service to follow it.' : 'Click an answer or a service to follow it.', st.group === 'category' ? ' Click a category to see its apps and sites.' : ''),
    st.group === 'category' && st.open
      ? h('div', { class: 'msg info row flow-focus' }, h('span', {}, h('b', {}, st.open), ' is broken out into its busiest apps and sites, on the right.'),
        h('span', { class: 'grow' }), h('button', { type: 'button', class: 'secondary small', onclick: () => openCat('') }, 'All categories'))
      : null,
    h('div', { class: 'row flow-kinds' }, kindBoxes, picker ? h('span', { class: 'grow' }) : null, picker),
    wrap, detail);

  const byId = Object.fromEntries((data.nodes || []).map(n => [n.id, n]));
  // redo redraws after a click on the map, letting its card shrink when
  // a device's profile or a selection closes.
  function redo() { dashRelease('d-flow'); draw(); }
  function draw() {
    if (!data.total) { fill(area, h('p', { class: 'muted' }, st.device ? 'No lookups from this device in this period.' : 'No lookups in this period yet.')); fill(detail); return; }
    const links = data.links.filter(l => st.kinds[l.kind]);
    const val = {};
    for (const l of links) {
      val[l.s] = val[l.s] || { in: 0, out: 0 }; val[l.t] = val[l.t] || { in: 0, out: 0 };
      val[l.s].out += l.n; val[l.t].in += l.n;
    }
    const nodes = data.nodes.filter(n => val[n.id]).map(n => ({ ...n, v: Math.max(val[n.id].in, val[n.id].out) }));
    if (!nodes.length) { fill(area, h('p', { class: 'muted' }, 'Nothing to show. Turn on a kind of lookup above.')); fill(detail); return; }
    const cols = [0, 1, 2, 3].map(c => nodes.filter(n => n.col === c));
    const full = document.fullscreenElement === card;
    const W = Math.max(680, area.clientWidth || card.clientWidth - 40);
    const most = Math.max(...cols.map(c => c.length));
    const H = full ? Math.max(360, window.innerHeight - 260) : Math.max(300, Math.min(620, most * 34));
    const nw = 10, gap = 8, left = Math.min(170, W * 0.2), right = Math.min(190, W * 0.22);
    const X = [left, left + (W - left - right - nw) * 0.3, left + (W - left - right - nw) * 0.64, W - right - nw];
    const k = Math.min(...cols.filter(c => c.length).map(c => (H - gap * (c.length - 1)) / c.reduce((a, n) => a + n.v, 0)));
    const pos = {};
    cols.forEach((c, i) => {
      const used = c.reduce((a, n) => a + Math.max(2, n.v * k), 0) + gap * (c.length - 1);
      let y = (H - used) / 2;
      for (const n of c) { pos[n.id] = { x: X[i], y, h: Math.max(2, n.v * k), out: 0, in: 0, n }; y += pos[n.id].h + gap; }
    });
    // Bands leave a box in the order of where they arrive, so they cross
    // as little as possible.
    const ordered = [...links].sort((a, b) => (pos[a.t].y - pos[b.t].y) || (pos[a.s].y - pos[b.s].y));
    const kindLabel = { internet: 'internet', internal: 'internal', blocked: 'blocked' };
    const total = links.filter(l => pos[l.s] && pos[l.s].n.col === 0).reduce((a, l) => a + l.n, 0) || 1;
    // nodeTip: a box's lookups, share and split by kind (and, for a
    // service, its busiest sites).
    const nodeTip = (n) => {
      const side = n.col === 0 ? links.filter(l => l.s === n.id) : links.filter(l => l.t === n.id);
      const kinds = {};
      for (const l of side) kinds[l.kind] = (kinds[l.kind] || 0) + l.n;
      return [h('b', {}, n.label), h('div', {}, fmtNum(n.v), ' lookups · ', fmtPct(n.v / total), ' of all'),
        Object.keys(kinds).length > 1 ? h('div', { class: 'muted' }, FLOW_KINDS.filter(([k]) => kinds[k]).map(([k, label]) => label + ' ' + fmtPct(kinds[k] / n.v)).join(' · ')) : null,
        n.col === 3 && n.domains && n.domains.length ? h('div', { class: 'muted mono' }, n.domains.slice(0, 3).join(', ')) : null,
        h('div', { class: 'muted small' }, n.col === 0 && n.device ? (st.device ? 'Click to see all devices' : 'Click to see only this device') : n.group ? 'Click to see its apps and sites' : n.parent ? 'In ' + n.parent + ' · click to follow' : 'Click to follow')];
    };
    const sel = st.sel && pos[st.sel] ? st.sel : '';
    const touches = (l) => l.s === sel || l.t === sel;
    const bands = ordered.map(l => {
      const s = pos[l.s], t = pos[l.t], w = l.n * k;
      const y0 = s.y + s.out + w / 2; s.out += w;
      return { l, s, t, w, y0 };
    });
    [...bands].sort((a, b) => (a.s.y - b.s.y) || (a.y0 - b.y0)).forEach(b => { b.y1 = b.t.y + b.t.in + b.w / 2; b.t.in += b.w; });
    const g = svg('svg', { width: W, height: H + 4, viewBox: '0 -2 ' + W + ' ' + (H + 4), class: 'flow', role: 'img', 'aria-label': 'Traffic map' });
    for (const b of bands) {
      const x0 = b.s.x + nw, x1 = b.t.x, m = (x0 + x1) / 2;
      const color = b.s.n.col === 0 ? flowColor(b.l.kind) : flowColor(b.s.n.col === 2 ? b.s.n.kind : b.t.n.kind);
      const p = svg('path', { d: `M${x0},${b.y0}C${m},${b.y0} ${m},${b.y1} ${x1},${b.y1}`, stroke: color, 'stroke-width': Math.max(1, b.w), class: 'band' + (sel ? (touches(b.l) ? ' on' : ' off') : '') });
      p.addEventListener('mousemove', (e) => showTip(e, [h('b', {}, b.s.n.label, ' → ', b.t.n.label), h('div', {}, fmtNum(b.l.n), ' ', kindLabel[b.l.kind] || '', ' lookups · ', fmtPct(b.l.n / total), ' of all')]));
      p.addEventListener('mouseleave', hideTip);
      g.append(p);
    }
    for (const id in pos) {
      const p = pos[id], n = p.n, leftSide = n.col === 0;
      const label = n.label.length > 26 ? n.label.slice(0, 25) + '…' : n.label;
      const tx = leftSide ? p.x - 7 : p.x + nw + (n.parent ? 15 : 7);
      const node = svg('g', { class: 'flow-node' + (sel === id ? ' sel' : ''), tabindex: 0, role: 'button', 'aria-label': n.label + ', ' + fmtNum(n.v) + ' lookups' },
        svg('rect', { x: p.x, y: p.y, width: nw, height: p.h, rx: 3, fill: n.col === 1 ? 'var(--text)' : n.col === 0 ? 'var(--muted)' : n.kind === 'service' ? 'var(--s-allowed)' : flowColor(n.kind) }),
        svg('rect', { x: leftSide ? p.x - left + 4 : p.x, y: p.y - 2, width: left - 4 + nw, height: p.h + 4, fill: 'transparent' }),
        svg('text', { x: tx, y: p.y + p.h / 2 + (p.h > 26 ? -2 : 4), 'text-anchor': leftSide ? 'end' : 'start' }, label),
        p.h > 26 ? svg('text', { x: tx, y: p.y + p.h / 2 + 13, 'text-anchor': leftSide ? 'end' : 'start', class: 'n' }, fmtNum(n.v)) : null);
      node.addEventListener('mousemove', (e) => showTip(e, nodeTip(n)));
      node.addEventListener('mouseleave', hideTip);
      const pick = () => {
        hideTip();
        if (n.col === 0 && n.device && data.devices) { focus(st.device ? null : { key: n.device, label: n.label }); return; }
        if (n.group && data.group === 'category') { openCat(n.group); return; }
        st.sel = st.sel === id ? '' : id; redo();
      };
      node.addEventListener('click', pick);
      node.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(); } });
      g.append(node);
    }
    // An opened category's apps and sites are bracketed under its name.
    for (const kids of [cols[3].filter(n => n.parent && n.kind !== 'blocked'), cols[3].filter(n => n.parent && n.kind === 'blocked')]) {
      if (!kids.length) continue;
      const top = pos[kids[0].id].y, last = pos[kids[kids.length - 1].id], bx = X[3] + nw + 5;
      g.append(svg('path', { d: `M${bx + 4},${top}H${bx}V${last.y + last.h}H${bx + 4}`, class: 'flow-bracket' }));
      if (top > 14) g.append(svg('text', { x: X[3] + nw + 7, y: top - 5, class: 'n flow-group-head' }, (kids[0].kind === 'blocked' ? 'Blocked ' + kids[0].parent.toLowerCase() : kids[0].parent) + ' \u25be'));
    }
    fill(area, g);
    if (st.device && !sel) {
      // Kept across the dashboard's refreshes for a minute, so the page
      // doesn't reload it (and jump) every few seconds.
      const key = st.device.key + '|' + range;
      let p = box.flowProfile;
      if (!p || p.key !== key || Date.now() - p.at > 60000) {
        const el = h('div', { class: 'dev-profile' }, h('p', { class: 'muted small' }, 'Loading this device\u2019s profile\u2026'));
        p = box.flowProfile = { key, at: Date.now(), el };
        deviceProfile(el, st.device.key, st.device.label, range);
      }
      fill(detail, p.el);
      return;
    }
    showDetail(sel && pos[sel] ? pos[sel].n : null, links);
  }

  // showDetail says what a picked box is and links to its queries.
  function showDetail(n, links) {
    if (!n) { fill(detail); return; }
    const q = (params) => '#/queries?' + new URLSearchParams({ ...params, ...(rq ? { range } : {}) }).toString();
    const ql = can('querylog.view');
    const share = fmtPct(n.v / links.filter(l => byId[l.s] && byId[l.s].col === 0).reduce((a, l) => a + l.n, 0));
    const kinds = {};
    for (const l of links) if (n.col === 0 ? l.s === n.id : l.t === n.id) kinds[l.kind] = (kinds[l.kind] || 0) + l.n;
    const split = FLOW_KINDS.filter(([k]) => kinds[k]).map(([k, label]) => fmtNum(kinds[k]) + ' ' + label.toLowerCase()).join(', ');
    const head = h('p', {}, h('b', {}, n.label), ' · ', fmtNum(n.v), ' lookups (', share, ' of all)', Object.keys(kinds).length > 1 ? ': ' + split : '');
    const acts = [];
    const result = { cache: 'cached', blocked: 'blocked', local: 'local', failed: 'failed', upstream: 'answered' }[n.kind];
    if (n.col === 0 && n.device && ql) acts.push(h('a', { href: q({ client: n.device }) }, 'Query log for this device'));
    if (n.col === 2 && result && ql) acts.push(h('a', { href: q({ result }) }, 'Query log: ' + (RESULTS[result] || [n.label])[0].toLowerCase()));
    if (n.col === 2 && n.kind === 'upstream') acts.push(h('a', { href: '#/performance' + (rq ? '?' + rq : '') }, 'Upstream performance'));
    if (n.col === 3 && n.country && ql) acts.push(h('a', { href: q({ country: n.country }) }, 'Query log for this country'));
    if (n.col === 3 && n.domains && n.domains.length) {
      acts.push(h('span', { class: 'muted' }, 'Busiest: '));
      n.domains.forEach(d => acts.push(ql ? h('a', { href: q({ search: d }), class: 'mono' }, d) : h('button', { type: 'button', class: 'link mono', onclick: () => domainDialog(d, range) }, d)));
    }
    const prof = n.col === 0 && n.device && ql ? h('div', { class: 'dev-profile' }, h('p', { class: 'muted small' }, 'Loading this device\u2019s profile\u2026')) : null;
    fill(detail, head, acts.length ? h('p', { class: 'row flow-acts' }, acts) : null, prof,
      h('p', { class: 'muted small' }, h('button', { type: 'button', class: 'link', onclick: () => { st.sel = ''; redo(); } }, 'Clear selection')));
    if (prof) deviceProfile(prof, n.device, n.label, range);
  }

  // The map is drawn as soon as its card is on the page (it sizes itself
  // to fit), in the same step, so the card never shows half drawn.
  const changed = st.changed; st.changed = false;
  steady(() => { if (changed) dashRelease('d-flow'); box.replaceChildren(card); draw(); });
  if (!box.flowWatch) {
    box.flowWatch = true;
    let t = 0;
    const redraw = () => { clearTimeout(t); t = setTimeout(() => box.flowRedraw && box.flowRedraw(), 120); };
    window.addEventListener('resize', redraw);
    document.addEventListener('fullscreenchange', redraw);
  }
  box.flowRedraw = () => { if (box.isConnected) draw(); };
}

// flowGroup reads (or, given one, remembers) how this browser last grouped
// the traffic map's sites: 'company' or 'category'.
function flowGroup(set) {
  try {
    if (set) localStorage.setItem('flow-group', set);
    const g = localStorage.getItem('flow-group');
    return g === 'category' || g === 'country' ? g : 'company';
  } catch (_) { return set || 'company'; }
}

// flowDevices is the device list for the map's search box, fetched at
// most once a minute however often the map refreshes.
function flowDevices(box) {
  const c = box.flowDevs;
  if (c && Date.now() - c.at < 60000) return c.p;
  const p = api('GET', '/devices').catch(() => (c ? c.p : []));
  box.flowDevs = { at: Date.now(), p };
  return p;
}

// trafficPage is the traffic map on a page of its own, for any device
// (#/traffic?device=<id or address>&range=7d): linked from the Devices
// page and from the map on the dashboard.
async function trafficPage(main) {
  const p = hashParams();
  const range = DASH_RANGES.includes(p.get('range')) ? p.get('range') : '24h';
  const box = h('div', { class: 'traffic-page' }, h('p', { class: 'muted' }, 'Loading…'));
  const dev = p.get('device');
  box.flowState = { group: flowGroup(), open: '', kinds: { internet: true, internal: true, blocked: true }, sel: '', device: dev ? { key: dev, label: dev } : null };
  const seg = rangeSeg(DASH_RANGES, range, (k) => {
    const d = box.flowState.device;
    const q = new URLSearchParams({ ...(d ? { device: d.key } : {}), ...(k === '24h' ? {} : { range: k }) }).toString();
    history.replaceState(null, '', '#/traffic' + (q ? '?' + q : ''));
    shownHash = location.hash;
    route();
  });
  fill(main, h('div', { class: 'page-head' }, h('h1', {}, 'Traffic map'), h('span', { class: 'grow' }), seg), box);
  await dashboardFlow(box, range, { page: true });
  timer = setInterval(() => { if (!document.hidden && box.isConnected) dashboardFlow(box, range, { page: true }); }, 60000);
}

// deviceProfile shows how one device uses the internet: when it is busy,
// what kinds of service and which companies it talks to, its busiest
// and blocked sites, risky lookups and anything it asks for on a beat.
// Built from the same history as the rest of the dashboard, filtered to
// the device's addresses.
async function deviceProfile(box, device, label, range) {
  const c = 'client=' + encodeURIComponent(device), rg = 'range=' + range;
  let sum, top, risky, beats;
  try {
    [sum, top, risky, beats] = await Promise.all([
      api('GET', '/analytics/summary?' + rg + '&' + c),
      api('GET', '/analytics/top?by=domains&limit=500&' + rg + '&' + c),
      api('GET', '/analytics/risky?limit=8&' + rg + '&' + c).catch(() => null),
      api('GET', '/analytics/beacons?range=24h&limit=8&' + c).catch(() => null),
    ]);
  } catch (e) { fill(box, h('p', { class: 'muted small' }, 'Couldn’t load the profile: ', e.message)); return; }
  const k = sum.counts || {};
  if (!k.total) { fill(box, h('p', { class: 'muted small' }, 'No lookups from this device in this period.')); return; }
  const rows = top.rows || [];
  const allowed = k.total - k.blocked, cacheable = allowed - (k.local || 0);
  // What it uses: allowed lookups grouped by kind of service and company.
  const byType = new Map(), byCo = new Map();
  for (const r of rows) {
    const n = r.total - r.blocked;
    if (n <= 0) continue;
    const t = r.type || {};
    const cat = t.category || 'Unknown', co = t.company || 'Unknown';
    byType.set(cat, (byType.get(cat) || 0) + n);
    byCo.set(co, (byCo.get(co) || 0) + n);
  }
  const ranked = (m) => [...m].filter(([key]) => key !== 'Unknown' && key !== 'Other').sort((a, b) => b[1] - a[1]).slice(0, 6);
  const shareList = (title, list) => {
    const most = list.length ? list[0][1] : 0;
    return h('div', {}, h('h3', {}, title), !list.length ? h('p', { class: 'muted small' }, 'Nothing known yet.') :
      h('table', { class: 'top' }, h('tbody', {}, list.map(([key, n]) => h('tr', {},
        h('td', {}, key, bar(n, most)), h('td', { class: 'num' }, fmtPct(n / (allowed || 1))))))));
  };
  // count: 'allowed', 'blocked' or 'all' lookups of each domain.
  const domainList = (title, list, count, empty) => {
    const blocked = count === 'blocked';
    const num = (r) => count === 'all' ? r.total : blocked ? r.blocked : r.total - r.blocked;
    const most = list.length ? Math.max(...list.map(num)) : 0;
    return h('div', {}, h('h3', {}, title), !list.length ? h('p', { class: 'muted small' }, empty) :
      h('table', { class: 'top' }, h('tbody', {}, list.map(r => {
        const n = num(r);
        return h('tr', {}, h('td', {}, h('button', { class: 'link mono', type: 'button', onclick: () => domainDialog(r.key, range) }, r.key), ' ', riskBadge(r.risk),
          count === 'all' && r.blocked ? h('span', { class: 'muted small' }, r.blocked === r.total ? ' all blocked' : ' ' + fmtNum(r.blocked) + ' blocked') : null,
          blocked ? null : typeLine(r.type), bar(n, most, blocked)), h('td', { class: 'num' }, fmtNum(n)));
      }))));
  };
  const busiest = rows.filter(r => r.total > r.blocked).sort((a, b) => (b.total - b.blocked) - (a.total - a.blocked)).slice(0, 8);
  const blockedTop = rows.filter(r => r.blocked).sort((a, b) => b.blocked - a.blocked).slice(0, 8);
  const riskRows = (risky && risky.rows) || [];
  const beatRows = (beats && beats.domains) || [];
  const stat = (v, what, title) => h('div', { class: 'dp-stat', title: title || null }, h('b', {}, v), h('span', { class: 'muted small' }, what));
  fill(box,
    h('h3', { class: 'dp-title' }, 'Profile: ', label, h('span', { class: 'muted small' }, ' · ', RANGES[range] || range)),
    h('div', { class: 'dp-stats' },
      stat(fmtNum(k.total), 'lookups'),
      stat(fmtPct(k.blocked / k.total), 'blocked', fmtNum(k.blocked) + ' blocked lookups'),
      stat(cacheable > 0 ? fmtPct(k.cached / cacheable) : '—', 'from cache', fmtNum(k.cached) + ' of ' + fmtNum(cacheable) + ' allowed lookups'),
      stat(fmtNum(rows.length) + (rows.length >= 500 ? '+' : ''), 'domains'),
      stat(fmtNum(riskRows.length), riskRows.length === 1 ? 'risky domain' : 'risky domains'),
      k.total ? stat(fmtMs(k.ms_sum / k.total), 'average answer') : null),
    h('div', { class: 'dp-chart' }, queryChart(sum)),
    h('div', { class: 'dp-grid' },
      shareList('Kinds of service', ranked(byType)),
      shareList('Companies', ranked(byCo)),
      domainList('Busiest sites', busiest, 'allowed', 'No allowed lookups.'),
      domainList('Most blocked', blockedTop, 'blocked', 'Nothing blocked.'),
      riskRows.length ? domainList('Risky lookups', riskRows.slice(0, 8), 'all', '') : null,
      h('div', {}, h('h3', {}, 'Repeating lookups ', h('span', { class: 'muted small' }, '(last 24 hours)')), !beatRows.length ? h('p', { class: 'muted small' }, 'Nothing on a steady beat.') :
        h('table', { class: 'top' }, h('tbody', {}, beatRows.map(x => h('tr', {},
          h('td', {}, h('button', { class: 'link mono', type: 'button', onclick: () => domainDialog(x.name, '24h') }, x.name), ' ', h('span', { class: 'badge' }, fmtEvery(x.period)), x.blocked ? h('span', { class: 'muted small' }, ' blocked') : null),
          h('td', { class: 'num' }, fmtNum(x.n)), h('td', { class: 'nowrap' }, domainButton(x.name, x.now)))))))),
    h('p', { class: 'muted small' }, 'Shares are of this device’s allowed lookups. Kinds of service and companies come from the domain catalog, so lesser-known sites aren’t counted there.'));
}

// ---------- device reports ----------

const REPORT_LEVELS = { high: 'Needs a look', medium: 'Worth a look', info: 'Notes', '': 'Nothing concerning' };

// reportsPage lists the weekly and monthly device reports the servers
// make in the background, and shows one: per device, what it did and
// anything worth a look.
async function reportsPage(main) {
  const params = hashParams();
  const head = h('div', { class: 'page-head' }, h('h1', {}, 'Device reports'), h('span', { class: 'grow' }));
  const setBox = h('div'), body = h('div', {}, h('p', { class: 'muted' }, 'Loading…'));
  fill(main, head, setBox, body);
  let info;
  try { info = await api('GET', '/reports'); } catch (e) { fill(body, msg('err', e.message)); return; }
  const reports = info.reports || [];
  const on = info.weekly || info.monthly;
  // The settings: admins switch reports on; others see what is on.
  const when = (k) => new Date(info.next[k]).toLocaleString(undefined, { weekday: 'short', day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' });
  const toggle = (k, label) => h('label', { class: 'svc-tile' }, h('input', { type: 'checkbox', checked: info[k], disabled: !isAdmin(), onchange: async (ev) => {
    const next = { weekly: info.weekly, monthly: info.monthly, [k]: ev.target.checked };
    try {
      await api('PATCH', '/settings', { reports: next });
      toast(ev.target.checked ? label + ' reports on. The last full ' + (k === 'weekly' ? 'week' : 'month') + '’s report is made within a few minutes.' : label + ' reports off. Saved reports are kept.');
      route();
    } catch (e) { ev.target.checked = !ev.target.checked; toast(e.message, 'err'); }
  } }), ' ', label, info[k] ? h('span', { class: 'muted small' }, ' · next ' + when(k)) : null);
  fill(setBox, h('details', { class: 'card rep-settings', open: !on || !reports.length },
    h('summary', {}, 'Automatic reports ', h('span', { class: 'pill ' + (on ? 'ok' : '') }, on ? [info.weekly ? 'Weekly' : '', info.weekly && info.monthly ? ' + ' : '', info.monthly ? 'Monthly' : ''] : 'Off')),
    h('p', { class: 'muted small' }, 'Once a week (Monday to Sunday) or once a month, every server sums up what each device did and flags anything worth a look: risky domains, blocked apps it kept trying, sudden jumps in activity, new devices and new sites. Reports are made in the background from the saved history, never while answering lookups, and stay on your servers (the last 26 weekly and 24 monthly). Times are in ', info.zone, '.'),
    h('div', { class: 'row' }, toggle('weekly', 'Weekly'), toggle('monthly', 'Monthly')),
    isAdmin() ? h('div', { class: 'row rep-actions' },
      h('button', { type: 'button', onclick: (ev) => runReport(ev.currentTarget, { kind: 'weekly' }) }, 'Make last week’s report now'),
      h('button', { type: 'button', onclick: (ev) => runReport(ev.currentTarget, { kind: 'monthly' }) }, 'Make last month’s report now'),
      reports.length ? h('button', { type: 'button', class: 'danger', onclick: async () => {
        if (!await ask('Delete all ' + plural(reports.length, 'saved report', 'saved reports') + ' on every server? They won’t be made again on their own; you can make the last week’s or month’s again with the buttons above.', 'Delete all')) return;
        try { await api('DELETE', '/reports/all'); toast('All reports deleted.'); history.replaceState(null, '', '#/reports'); shownHash = location.hash; route(); } catch (e) { toast(e.message, 'err'); }
      } }, 'Delete all reports') : null)
      : h('p', { class: 'muted small' }, 'Only an admin can turn reports on or off, make them again or delete them.')));
  // The picker: saved reports, and the current period so far.
  const opts = reports.map(r => ({ key: r.id, label: reportTitle(r) + (r.attention ? ' · ' + plural(r.attention, 'device needs', 'devices need') + ' a look' : '') }));
  opts.push({ key: 'preview:weekly', label: 'This week so far' }, { key: 'preview:monthly', label: 'This month so far' });
  let cur = params.get('id') || (reports.length ? reports[0].id : 'preview:weekly');
  if (!opts.some(o => o.key === cur)) cur = opts[0].key;
  const pick = h('select', { 'aria-label': 'Report', class: 'rep-pick', onchange: (ev) => { cur = ev.target.value; history.replaceState(null, '', '#/reports?id=' + encodeURIComponent(cur)); shownHash = location.hash; load(); } },
    opts.map(o => h('option', { value: o.key, selected: o.key === cur }, o.label)));
  head.append(pick, h('button', { type: 'button', class: 'no-print', title: 'Print the report, or save it as a PDF', onclick: () => { body.querySelectorAll('details.rep-dev').forEach(d => { d.open = true; }); window.print(); } }, 'Print'));
  async function load() {
    fill(body, h('p', { class: 'muted' }, cur.startsWith('preview:') ? 'Adding up the period so far…' : 'Loading…'));
    let rep;
    try {
      rep = cur.startsWith('preview:') ? await api('GET', '/reports/preview?kind=' + cur.slice(8)) : await api('GET', '/reports/' + encodeURIComponent(cur));
    } catch (e) { fill(body, msg('err', e.message)); return; }
    reportView(body, rep);
  }
  await load();
}

// runReport makes a report again (a saved one by id, or the last finished
// week or month by kind) and opens it.
async function runReport(btn, body) {
  const label = btn.textContent;
  btn.disabled = true;
  btn.textContent = 'Adding up…';
  try {
    const r = await api('POST', '/reports/run', body);
    const failed = (r.servers || []).filter(x => !x.ok);
    toast(failed.length ? 'Report made, but not saved on ' + failed.map(x => x.server + ' (' + x.error + ')').join(', ') + '.' : 'Report made on every server.', failed.length ? 'err' : undefined);
    history.replaceState(null, '', '#/reports?id=' + encodeURIComponent(r.id));
    shownHash = location.hash;
    route();
  } catch (e) { toast(e.message, 'err'); btn.disabled = false; btn.textContent = label; }
}

function fmtDay(d) { return d.toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' }); }

function reportTitle(r) {
  const from = new Date(r.from), to = new Date(new Date(r.to).getTime() - 1000);
  if (r.kind === 'monthly') return from.toLocaleDateString(undefined, { month: 'long', year: 'numeric' });
  const d = (x, y) => x.toLocaleDateString(undefined, { day: 'numeric', month: 'short', ...(y ? { year: 'numeric' } : {}) });
  return 'Week of ' + d(from) + ' – ' + d(to, true);
}

function reportView(box, rep) {
  const devs = rep.devices || [];
  const range = rep.kind === 'monthly' ? '30d' : '7d';
  const quietNote = rep.more ? h('p', { class: 'muted small' }, plural(rep.more, 'quieter device is', 'quieter devices are') + ' left out.') : null;
  let only = rep.attention > 0, q = '';
  const list = h('div', { class: 'rep-list' });
  const draw = () => {
    let shown = only ? devs.filter(d => d.level === 'high' || d.level === 'medium') : devs;
    if (q) shown = shown.map(d => ({ d, s: fuzzyFind(q, [d.name, d.group, ...(d.addrs || [])]) })).filter(x => x.s > 0).sort((a, b) => b.s - a.s).map(x => x.d);
    fill(list, shown.length ? shown.map(d => reportDevice(d, rep, range, only)) : h('p', { class: 'muted' }, q ? 'No device matches.' : 'No devices.'));
  };
  const seg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Devices to show' },
    h('button', { type: 'button', 'aria-pressed': String(only), onclick: (ev) => { only = true; ev.currentTarget.nextSibling.setAttribute('aria-pressed', 'false'); ev.currentTarget.setAttribute('aria-pressed', 'true'); draw(); } }, 'Need a look (' + rep.attention + ')'),
    h('button', { type: 'button', 'aria-pressed': String(!only), onclick: (ev) => { only = false; ev.currentTarget.previousSibling.setAttribute('aria-pressed', 'false'); ev.currentTarget.setAttribute('aria-pressed', 'true'); draw(); } }, 'All devices (' + devs.length + ')'));
  const search = h('input', { type: 'search', placeholder: 'Find a device', 'aria-label': 'Find a device', oninput: (ev) => { q = ev.target.value.trim(); draw(); } });
  const tile = (label, value, sub, tone) => { const t = h('div', { class: 'tile' }, h('div', { class: 'label' }, label), h('div', { class: 'value' }, value), sub ? h('div', { class: 'sub muted' }, sub) : null); if (tone) t.style.setProperty('--tone', tone); return t; };
  const from = new Date(rep.from), to = new Date(rep.to);
  fill(box,
    h('div', { class: 'card rep-head' },
      h('h2', {}, reportTitle(rep), rep.preview ? h('span', { class: 'badge accent' }, 'so far') : null),
      h('p', { class: 'muted small' }, fmtDay(from), ' to ', fmtDay(new Date(to.getTime() - 1000)), ' · times in ', rep.zone,
        rep.preview ? ' · added up just now, not saved' : ' · made ' + fmtTime(rep.generated)),
      coverage(rep.nodes),
      isAdmin() && !rep.preview ? h('div', { class: 'row rep-actions no-print' },
        h('button', { type: 'button', title: 'Add this period up again from the history, on every server', onclick: (ev) => runReport(ev.currentTarget, { id: rep.id }) }, 'Run again'),
        h('button', { type: 'button', class: 'danger', onclick: async () => {
          if (!await ask('Delete the report for ' + reportTitle(rep) + ' on every server? It won’t be made again on its own; Run again or “Make last ' + (rep.kind === 'monthly' ? 'month' : 'week') + '’s report now” brings it back.', 'Delete report')) return;
          try { await api('DELETE', '/reports/' + encodeURIComponent(rep.id)); toast('Report deleted.'); history.replaceState(null, '', '#/reports'); shownHash = location.hash; route(); } catch (e) { toast(e.message, 'err'); }
        } }, 'Delete')) : null,
      rep.compared ? null : h('p', { class: 'muted small' }, 'History before this period is too short to compare with, so “usual activity” and “new sites” are left out.')),
    h('div', { class: 'grid' },
      tile('Devices', fmtNum(devs.length + (rep.more || 0))),
      tile('Need a look', fmtNum(rep.attention), rep.attention ? 'see below' : 'nothing concerning', rep.attention ? 'var(--bad)' : 'var(--ok)'),
      tile('Lookups', fmtNum(rep.lookups)),
      tile('Blocked', rep.lookups ? fmtPct(rep.blocked / rep.lookups) : '—', fmtNum(rep.blocked) + ' lookups', 'var(--s-blocked)')),
    !devs.length ? h('div', { class: 'card' }, h('p', { class: 'muted' }, 'No lookups in this period.')) : [
      h('div', { class: 'row rep-tools no-print' }, rep.attention ? seg : null, search),
      list, quietNote]);
  draw();
}

// reportDevice is one device's section of a report.
function reportDevice(d, rep, range, open) {
  const allowed = d.lookups - d.blocked;
  const change = d.usual ? d.per_day / d.usual : 0;
  const lvl = d.level || '';
  const shareList = (title, rows, total, opts) => {
    const most = rows.length ? rows[0].n : 0;
    return h('div', {}, h('h3', {}, title), !rows.length ? h('p', { class: 'muted small' }, opts.empty) :
      h('table', { class: 'top' }, h('tbody', {}, rows.map(r => h('tr', {},
        h('td', {}, opts.domain && r.domain ? h('button', { class: 'link', type: 'button', title: 'Busiest: ' + r.domain, onclick: () => domainDialog(r.domain, range) }, r.name) : r.name,
          opts.cat && r.category && r.category !== 'Other' ? h('span', { class: 'muted small' }, ' · ' + r.category) : null,
          bar(r.n, most, opts.blocked)),
        h('td', { class: 'num' }, opts.pct ? fmtPct(r.n / (total || 1)) : fmtNum(r.n)))))));
  };
  const concerns = (d.concerns || []).map(c => h('li', { class: 'rep-concern lv-' + c.level },
    h('b', {}, c.title), c.detail ? h('span', { class: 'muted' }, ' ', c.detail) : null,
    c.names && c.names.length ? h('div', { class: 'rep-names' }, c.names.map(n => h('button', { type: 'button', class: 'link mono', onclick: () => domainDialog(n, range) }, n))) : null));
  const links = can('querylog.view') ? h('div', { class: 'row small no-print' },
    h('a', { href: '#/queries?' + new URLSearchParams({ client: d.key, range }) }, 'Query log'),
    h('a', { href: '#/traffic?' + new URLSearchParams({ device: d.key, range }) }, 'Traffic map')) : null;
  return h('details', { class: 'card rep-dev lv-' + (lvl || 'none'), open: open && (lvl === 'high' || lvl === 'medium') },
    h('summary', {},
      h('span', { class: 'rep-name' }, d.name, d.group ? h('span', { class: 'muted small' }, ' · ' + d.group) : null,
        d.name !== d.key && d.addrs && d.addrs.length ? h('span', { class: 'muted small mono' }, ' ' + d.addrs.slice(0, 2).join(', ')) : null),
      h('span', { class: 'grow' }),
      h('span', { class: 'rep-sum muted small' }, fmtNum(d.lookups) + ' lookups · ' + fmtPct(d.lookups ? d.blocked / d.lookups : 0) + ' blocked',
        change >= 1.5 || (change && change <= 0.5) ? h('span', { class: change >= 1.5 ? 'rep-up' : '' }, ' · ' + change.toFixed(1) + '× usual') : null),
      h('span', { class: 'pill rep-lv ' + ({ high: 'bad', medium: 'warn', info: '', '': 'ok' })[lvl] }, REPORT_LEVELS[lvl])),
    concerns.length ? h('ul', { class: 'rep-concerns' }, concerns) : h('p', { class: 'muted small' }, 'Nothing concerning this period.'),
    h('div', { class: 'dp-stats' },
      h('div', { class: 'dp-stat' }, h('b', {}, fmtNum(Math.round(d.per_day))), h('span', { class: 'muted small' }, 'lookups a day')),
      d.usual ? h('div', { class: 'dp-stat' }, h('b', {}, fmtNum(Math.round(d.usual))), h('span', { class: 'muted small' }, 'usual a day')) : null,
      h('div', { class: 'dp-stat' }, h('b', {}, d.active_days + ' / ' + (d.days || []).length), h('span', { class: 'muted small' }, 'days active')),
      h('div', { class: 'dp-stat' }, h('b', {}, fmtNum(d.domains)), h('span', { class: 'muted small' }, 'domains')),
      d.new_count ? h('div', { class: 'dp-stat' }, h('b', {}, fmtNum(d.new_count)), h('span', { class: 'muted small' }, 'new sites')) : null),
    h('div', { class: 'rep-charts' },
      h('div', {}, h('h3', {}, 'Time of day'), hourBars(d.hours)),
      (d.days || []).length > 1 ? h('div', {}, h('h3', {}, 'Each day'), dayBars(d.days, rep)) : null),
    h('div', { class: 'dp-grid' },
      shareList('What it’s used for', d.categories || [], allowed, { pct: true, empty: 'Nothing known yet.' }),
      shareList('Top apps and sites', d.services || [], allowed, { pct: true, domain: true, cat: true, empty: 'No allowed lookups.' }),
      shareList('Most blocked', d.top_blocked || [], d.blocked, { domain: true, blocked: true, empty: 'Nothing blocked.' }),
      (d.risky || []).length ? h('div', {}, h('h3', {}, 'Risky lookups'), h('table', { class: 'top' }, h('tbody', {}, d.risky.map(r => h('tr', {},
        h('td', {}, h('button', { class: 'link mono', type: 'button', onclick: () => domainDialog(r.name, range) }, r.name), ' ', riskBadge(r.risk),
          r.dismissed ? h('span', { class: 'muted small' }, ' set aside') : null,
          h('div', { class: 'small muted' }, (r.risk.reasons || []).join(' · '))),
        h('td', { class: 'num' }, fmtNum(r.n), r.blocked ? h('div', { class: 'muted small' }, r.blocked === r.n ? 'all blocked' : fmtNum(r.blocked) + ' blocked') : null)))))) : null,
      (d.new || []).length ? shareList('New sites', d.new, 0, { domain: true, cat: true, empty: '' }) : null),
    links);
}

// hourBars is lookups by hour of day, midnight to midnight.
function hourBars(hours) {
  const max = Math.max(1, ...hours), W = 240, H = 48, bw = W / 24;
  return svg('svg', { viewBox: '0 0 ' + W + ' ' + (H + 12), class: 'rep-bars', role: 'img', 'aria-label': 'Lookups by hour of day' },
    hours.map((n, i) => svg('rect', { x: (i * bw + 1).toFixed(1), y: (H - H * n / max).toFixed(1), width: (bw - 2).toFixed(1), height: Math.max(n ? 1 : 0, H * n / max).toFixed(1), class: i < 5 ? 'night' : '' },
      svg('title', {}, String(i).padStart(2, '0') + ':00 · ' + fmtNum(n) + ' lookups'))),
    [0, 6, 12, 18].map(i => svg('text', { x: (i * bw + 1).toFixed(1), y: H + 10 }, String(i).padStart(2, '0'))));
}

// dayBars is lookups on each day of the period.
function dayBars(days, rep) {
  const max = Math.max(1, ...days), n = days.length, W = 240, H = 48, bw = W / n;
  const from = new Date(rep.from);
  const label = (i) => { const x = new Date(from); x.setDate(x.getDate() + i); return x; };
  const marks = n <= 7 ? days.map((_, i) => i) : [0, 7, 14, 21, 28].filter(i => i < n);
  return svg('svg', { viewBox: '0 0 ' + W + ' ' + (H + 12), class: 'rep-bars', role: 'img', 'aria-label': 'Lookups each day' },
    days.map((v, i) => svg('rect', { x: (i * bw + 1).toFixed(1), y: (H - H * v / max).toFixed(1), width: Math.max(1, bw - 2).toFixed(1), height: Math.max(v ? 1 : 0, H * v / max).toFixed(1) },
      svg('title', {}, label(i).toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', month: 'short' }) + ' · ' + fmtNum(v) + ' lookups'))),
    marks.map(i => svg('text', { x: (i * bw + 1).toFixed(1), y: H + 10 }, n <= 7 ? label(i).toLocaleDateString(undefined, { weekday: 'narrow' }) : String(label(i).getDate()))));
}

// ---------- performance ----------

// upstreamLabel names an upstream server the way people know it.
function upstreamLabel(u) {
  if (/^udp:\/\/127\.0\.0\.1:5335$/.test(u)) return 'Unbound (built in)';
  return u.replace(/^https:\/\/([^/]+).*/, '$1 (HTTPS)').replace(/^tls:\/\/([^:/]+).*/, '$1 (TLS)').replace(/^(?:udp|tcp):\/\/(.+)$/, '$1 (plain DNS)');
}

function fmtMs(ms) {
  if (ms === null || ms === undefined || !isFinite(ms)) return '—';
  if (ms >= 1000) return (ms / 1000).toFixed(1) + ' s';
  if (ms >= 10) return ms.toFixed(0) + ' ms';
  if (ms >= 1) return ms.toFixed(1) + ' ms';
  return ms.toFixed(2) + ' ms';
}

// fmtQ formats a percentile. The finest histogram bucket is 0 to 0.1 ms,
// where most cached answers land, so a percentile inside it is only known
// to be under 0.1 ms: say that rather than an interpolated guess.
function fmtQ(ms) { return ms > 0 && ms <= 0.1 ? 'under 0.1 ms' : fmtMs(ms); }

function fmtPct(f) { return f > 0 && f < 0.001 ? '<0.1%' : (100 * (f || 0)).toFixed(1) + '%'; }

// usualNote compares a value with what is usual: "usually 12 ms".
function usualNote(cur, usual, fmt, worseIfHigher) {
  if (usual === null || usual === undefined || !isFinite(usual)) return null;
  let cls = 'muted';
  if (usual > 0) {
    const r = cur / usual;
    if (worseIfHigher ? r > 1.5 : r < 0.67) cls = 'worse';
    else if (worseIfHigher ? r < 0.8 : r > 1.2) cls = 'better';
  }
  return h('span', { class: cls }, 'usually ', fmt(usual));
}

// niceMax rounds a chart's top value up to 1, 2 or 5 × 10ⁿ steps and
// returns the top and the step between grid lines.
function niceMax(v, lines) {
  const raw = Math.max(v, 1e-6) / lines;
  const p = Math.pow(10, Math.floor(Math.log10(raw)));
  const step = [1, 2, 2.5, 5, 10].map(m => m * p).find(s => s >= raw);
  return { top: step * Math.ceil(v / step - 1e-9) || step, step };
}

// latencyChart draws response times over time in two panels that share a
// time axis, each on its own linear scale from zero: upstream lookups on
// top (milliseconds) and all answers below (mostly from cache, fractions
// of a millisecond). A shared log scale made 10 ms and 100 ms look close
// together, so each panel's height now means the same thing everywhere.
// The time axis starts where the history starts, not at an empty start
// of the period. Unusual buckets are shaded in both panels.
function latencyChart(view, step, from, to, anomalies) {
  const byT = new Map(view.series.map(p => [p.t, p]));
  const align = (t) => t - ((t % step) + step) % step;
  // Start at the first bucket with queries if that is later than the
  // period's start, so a new server doesn't show mostly empty space.
  const withData = view.series.filter(p => p.queries > 0);
  if (!withData.length) return null;
  const trimmed = withData[0].t > align(from);
  const pts = [];
  for (let t = withData[0].t; t < to; t += step) pts.push(byT.get(t) || { t, queries: 0, lookups: 0 });
  if (!pts.length) return null;

  const panels = [
    { title: 'Lookups (not in cache, asked upstream)', count: 'lookups', series: [
      { key: 'lookup_avg_ms', label: 'Average', cls: 's1' },
      { key: 'lookup_p95_ms', label: '95th percentile', cls: 's2' }] },
    { title: 'All answers (most come from cache)', count: 'queries', series: [
      { key: 'p50_ms', label: 'Median', cls: 's3' }] },
  ];
  const W = 720, padL = 56, padR = 8, axisH = 22, gap = 30, titleH = 18;
  const heights = [150, 70];
  let yOff = 0;
  const g = [];
  const idx = new Map(pts.map((p, i) => [p.t, i]));
  const bw = (W - padL - padR) / pts.length;
  const xc = (i) => padL + i * bw + bw / 2;
  panels.forEach((pn, pi) => {
    const top = yOff + titleH, ph = heights[pi], bottom = top + ph;
    pn.top = top; pn.bottom = bottom;
    const vals = [];
    pts.forEach(p => { if (p[pn.count] >= 1) pn.series.forEach(s => { if (p[s.key] > 0) vals.push(p[s.key]); }); });
    g.push(svg('text', { x: padL, y: yOff + 12, class: 'axis panel-title' }, document.createTextNode(pn.title)));
    if (!vals.length) {
      g.push(svg('text', { x: padL + (W - padL) / 2, y: top + ph / 2, 'text-anchor': 'middle', class: 'axis' }, document.createTextNode(pn.count === 'lookups' ? 'No lookups in this period' : 'No queries in this period')));
      yOff = bottom + gap;
      return;
    }
    const { top: max, step: tick } = niceMax(Math.max(...vals), pi === 0 ? 4 : 2);
    const y = (v) => bottom - ph * Math.min(v, max) / max;
    (anomalies || []).forEach(a => {
      const i0 = idx.get(a.t), i1 = idx.get(a.end);
      if (i0 === undefined) return;
      g.push(svg('rect', { x: padL + i0 * bw, y: top, width: ((i1 === undefined ? i0 : i1) - i0 + 1) * bw, height: ph, class: 'anom ' + a.severity }));
    });
    for (let v = 0; v <= max + tick / 1e6; v += tick) {
      g.push(svg('line', { x1: padL, x2: W - padR, y1: y(v), y2: y(v), class: 'grid-line' + (v === 0 ? ' base' : '') }));
      g.push(svg('text', { x: padL - 6, y: y(v) + 4, 'text-anchor': 'end', class: 'axis' }, document.createTextNode(v === 0 ? '0' : fmtMs(v))));
    }
    pn.series.forEach(s => {
      const ok = (p) => p[s.key] > 0 && p[pn.count] >= 1;
      let d = '', pen = false;
      pts.forEach((p, i) => {
        if (!ok(p)) { pen = false; return; }
        d += (pen ? 'L' : 'M') + xc(i).toFixed(1) + ' ' + y(p[s.key]).toFixed(1);
        pen = true;
      });
      if (d) g.push(svg('path', { d, class: 'line ' + s.cls }));
      // Lone points (gaps on both sides) as dots, so they show.
      pts.forEach((p, i) => {
        const has = (j) => j >= 0 && j < pts.length && ok(pts[j]);
        if (ok(p) && !has(i - 1) && !has(i + 1)) g.push(svg('circle', { cx: xc(i), cy: y(p[s.key]), r: 2.5, class: 'dot-' + s.cls }));
      });
    });
    yOff = bottom + gap;
  });
  const H = panels[1].bottom + axisH;
  const every = Math.ceil(pts.length / 6);
  const tip = h('div', { class: 'chart-tip', hidden: true });
  pts.forEach((p, i) => {
    if (i % every === 0) g.push(svg('text', { x: xc(i), y: H - 6, 'text-anchor': 'middle', class: 'axis' }, document.createTextNode(bucketLabel(p.t, step))));
    const hit = svg('rect', { x: padL + i * bw, y: 0, width: bw, height: H - axisH, class: 'hit' });
    const show = () => {
      fill(tip, h('b', {}, bucketLabel(p.t, step, true)),
        p.queries ? [h('div', {}, fmtNum(p.queries), ' queries, median ', fmtQ(p.p50_ms), ', 95% under ', fmtQ(p.p95_ms)),
          p.lookups ? h('div', {}, fmtNum(p.lookups), ' lookups: ', fmtMs(p.lookup_avg_ms), ' average, 95% under ', fmtMs(p.lookup_p95_ms)) : null,
          h('div', { class: 'muted' }, fmtPct(p.cache_hit), ' from cache', p.failed ? ', ' + fmtNum(p.failed) + ' failed' : '')]
          : h('div', { class: 'muted' }, 'No queries'));
      tip.hidden = false;
      tip.style.left = Math.min(80, Math.max(12, (xc(i) / W) * 100)) + '%';
    };
    hit.addEventListener('mouseenter', show);
    hit.addEventListener('mouseleave', () => { tip.hidden = true; });
    g.push(hit);
  });
  const chart = svg('svg', { viewBox: `0 0 ${W} ${H}`, class: 'chart', role: 'img', 'aria-label': 'Response times over time: lookups and all answers, each on its own scale' }, g);
  const table = h('details', { class: 'small' }, h('summary', { class: 'muted' }, 'Show as a table'),
    h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Time'), h('th', {}, 'Queries'), h('th', {}, 'Median'), h('th', {}, '95%'), h('th', {}, '99%'), h('th', {}, 'Lookups'), h('th', {}, 'Lookup avg'), h('th', {}, 'Lookup 95%'), h('th', {}, 'From cache'), h('th', {}, 'Failed'))),
      h('tbody', {}, pts.filter(p => p.queries).map(p => h('tr', {}, h('td', {}, bucketLabel(p.t, step, true)), h('td', {}, fmtNum(p.queries)), h('td', {}, fmtQ(p.p50_ms)), h('td', {}, fmtQ(p.p95_ms)), h('td', {}, fmtQ(p.p99_ms)),
        h('td', {}, fmtNum(p.lookups)), h('td', {}, p.lookups ? fmtMs(p.lookup_avg_ms) : '—'), h('td', {}, p.lookups ? fmtMs(p.lookup_p95_ms) : '—'), h('td', {}, fmtPct(p.cache_hit)), h('td', {}, fmtNum(p.failed))))))));
  // One plain sentence on the gap the two scales hide: how much longer a
  // lookup takes than a typical answer.
  const s = view.summary;
  const ratio = s.lookups && s.p50_ms > 0 ? s.lookup_avg_ms / s.p50_ms : 0;
  const story = s.lookups ? h('p', { class: 'small story' },
    h('b', {}, fmtPct(s.cache_hit)), ' answered from cache, typically in ', h('b', {}, fmtQ(s.p50_ms)), '. ',
    'The rest were looked up upstream, averaging ', h('b', {}, fmtMs(s.lookup_avg_ms)),
    ratio >= 2 ? [' (about ', h('b', {}, ratio >= 10 ? fmtNum(Math.round(ratio / 10) * 10) : Math.round(ratio), '×'), ' longer)'] : null,
    ', and 95% of them took under ', h('b', {}, fmtQ(s.lookup_p95_ms)), '.') : null;
  return h('div', {}, story,
    h('div', { class: 'legend small' }, panels.flatMap(pn => pn.series).map(s => h('span', {}, h('span', { class: 'key ' + s.cls }), s.label === 'Median' ? 'Median, all answers' : 'Lookups, ' + s.label.toLowerCase())),
      (anomalies || []).length ? h('span', {}, h('span', { class: 'key anom' }), 'Unusual') : null),
    h('div', { class: 'chart-wrap' }, chart, tip),
    trimmed ? h('p', { class: 'muted small' }, 'No queries recorded before ', bucketLabel(pts[0].t, step, true), ', so the chart starts there.') : null,
    table);
}

// distChart shows how many queries took how long.
function distChart(dist) {
  const rows = dist.map((d, i) => ({ ...d, lo: i ? dist[i - 1].le : 0 }));
  const total = rows.reduce((a, r) => a + r.all, 0);
  if (!total) return null;
  // Trim empty buckets at both ends.
  let a = 0, b = rows.length - 1;
  while (a < b && !rows[a].all) a++;
  while (b > a && !rows[b].all) b--;
  const shown = rows.slice(a, b + 1);
  const top = Math.max(...shown.map(r => r.all));
  const label = (r) => r.le ? (r.lo ? fmtMs(r.lo) + '–' : 'under ') + fmtMs(r.le) : 'over ' + fmtMs(r.lo);
  let cum = 0;
  shown.forEach(r => { cum += r.all; r.cum = cum; });
  return h('div', { class: 'scroll' }, h('table', { class: 'top dist' }, h('thead', {}, h('tr', {}, h('th', {}, 'Time'), h('th', { class: 'num' }, 'Queries'), h('th', { class: 'num' }, 'Of which lookups'), h('th', { class: 'num' }, 'Answered by now'))),
    h('tbody', {}, shown.filter(r => r.all).map(r => h('tr', {}, h('td', { class: 'nowrap' }, label(r), bar(r.all, top)), h('td', { class: 'num' }, fmtNum(r.all)), h('td', { class: 'num' }, fmtNum(r.lookups)), h('td', { class: 'num' }, fmtPct(r.cum / total)))))));
}

// CACHE_REASONS explain each reason a lookup wasn't answered from the
// cache, and what might help (c is the cache settings).
const CACHE_REASONS = {
  first: ['First lookup', 'The first time a name was asked for on that server in this period. Every name has to be looked up once.',
    (c, multi) => multi ? 'Each server keeps its own cache, so devices that use both servers fill both.' : ''],
  short: ['Very short cache time', 'The site asked for its answer to be kept under a minute (common for ad, tracking and CDN names), and it had run out.',
    (c) => 'Raising the minimum cache time keeps them longer, at the cost of answers being a little older' + (c.min_ttl ? ' (now ' + c.min_ttl + ' s).' : ' (now off).') + (c.prefetch ? '' : ' Prefetch also helps popular names.')],
  expired: ['Expired', 'Asked again after the answer’s cache time had run out.',
    (c) => [c.prefetch ? 'Prefetch is on, so popular names are refreshed before they expire.' : 'Turning on prefetch refreshes popular names before they expire.',
      c.serve_stale ? ' Serve-stale is on: when upstream is slow, the expired answer is used.' : ''].join('')],
  early: ['Should have been cached', 'Asked again while the last answer should still have been in the cache.',
    (c) => 'The cache was restarted or cleared, or was full' + (c.max_entries ? ' (it holds ' + fmtNum(c.max_entries) + ' answers)' : '') + '.' +
      (c.max_ttl ? ' The cache also keeps answers at most ' + fmtDur(c.max_ttl) + ', whatever the site asks for.' : '') + (c.persist ? '' : ' Keeping the cache across restarts would help after updates.')],
  failed: ['Failed', 'The lookup failed, or came right after one that did. Failures aren’t cached, so each retry goes upstream.', () => 'See the upstream servers below for timeouts and errors.'],
  unknown: ['No cache time recorded', 'Answers without records (names that don’t exist, or have no address of that type), or history from before DNServ kept cache times.', () => ''],
};

// cacheReport shows why lookups weren't answered from the cache.
// cacheFillCard shows how full each server's answer cache is right now:
// answers held out of what it can hold, how many are still fresh, and
// whether answers that were still good had to be pushed out for room
// (the sign it is too small).
function cacheFillCard(fills, cfg) {
  const ok = fills.filter(f => f.fill);
  if (!fills.length) return null;
  const evicting = ok.some(f => f.fill.evicted > 0 && f.fill.entries >= f.fill.max * 0.95);
  // One stacked block per server (name and percent on top, the bar, then
  // the details) so long server names never squeeze into a narrow column.
  const row = (f) => {
    if (!f.fill) return h('div', { class: 'fill-row' }, h('div', { class: 'fill-head' }, h('b', {}, f.server)), h('div', { class: 'muted small' }, f.error || 'No answer'));
    const x = f.fill, used = x.max ? x.entries / x.max : 0;
    const meter = h('div', { class: 'fill-meter', role: 'img', 'aria-label': fmtPct(used) + ' full' },
      h('span', { class: 'fresh', title: fmtNum(x.fresh) + ' fresh' }), h('span', { class: 'stale', title: fmtNum(x.usable - x.fresh) + ' expired, kept for when upstream is down' }),
      h('span', { class: 'old', title: fmtNum(x.entries - x.usable) + ' expired, waiting to be replaced' }));
    const [a, b, c] = meter.children;
    a.style.width = (x.max ? 100 * x.fresh / x.max : 0) + '%';
    b.style.width = (x.max ? 100 * (x.usable - x.fresh) / x.max : 0) + '%';
    c.style.width = (x.max ? 100 * (x.entries - x.usable) / x.max : 0) + '%';
    const saved = x.saved ? new Date(x.saved * 1000).toISOString() : '';
    return h('div', { class: 'fill-row' },
      h('div', { class: 'fill-head' }, h('b', {}, f.server), h('b', {}, fmtPct(used), ' full')),
      meter,
      h('div', { class: 'muted small' }, fmtNum(x.entries), ' of ', fmtNum(x.max), ' answers · ', fmtNum(x.fresh), ' fresh · ',
        h('span', { class: x.evicted ? 'worse' : null, title: 'Answers still good that were pushed out to make room, since the server started' },
          x.evicted ? fmtNum(x.evicted) + ' pushed out for room' : 'none pushed out')),
      h('div', { class: 'muted small' }, x.restored ? fmtNum(x.restored) + ' answers reloaded from disk at start' : 'Nothing reloaded from disk at start',
        ' · ', saved ? h('span', { title: fmtTime(saved) }, 'saved to disk ' + ago(saved)) : 'not saved to disk yet'));
  };
  return h('div', { class: 'card' },
    h('h2', {}, 'How full the cache is'),
    h('div', { class: 'fill-list' }, fills.map(row)),
    h('p', { class: 'legend small' }, h('span', {}, h('span', { class: 'key cached' }), 'Fresh'), h('span', {}, h('span', { class: 'key fill-stale' }), 'Expired, kept for when upstream is down'),
      h('span', {}, h('span', { class: 'key fill-old' }), 'Expired, waiting to be replaced')),
    evicting ? msg('warn', ['The cache is full and has been pushing out answers that were still good. A bigger cache would answer more from memory.',
      can('upstream.manage') ? [' Raise the cache size under ', h('a', { href: '#/upstream?card=cache' }, 'Upstream & cache'), '.'] : ''])
      : h('p', { class: 'muted small' }, 'Each server has its own cache', cfg && cfg.max_entries ? ', holding up to ' + fmtNum(cfg.max_entries) + ' answers' : '', '. When it is full, the least recently used answers make room for new ones. As of when you opened this page.'));
}

async function cacheReport(box, range, multi) {
  const r = ['30d', '90d'].includes(range) ? '7d' : range;
  let d;
  try { d = await api('GET', '/analytics/cache?range=' + r); } catch (_) { return; }
  const total = d.hits + d.misses;
  const fillCard = cacheFillCard(d.fill || [], d.cache);
  if (!total) { fill(box, fillCard); return; }
  const reasons = d.reasons.filter(x => x.n > 0);
  const colors = MISS_COLORS;
  const strip = h('div', { class: 'cache-strip', role: 'img', 'aria-label': 'Cache hits and misses' },
    h('span', { class: 'seg-hit', title: 'From the cache: ' + fmtNum(d.hits) }, ''),
    reasons.map(x => h('span', { title: CACHE_REASONS[x.reason][0] + ': ' + fmtNum(x.n) }, '')));
  // Bar widths and colors are set as properties (the page's security
  // policy allows that, not style attributes).
  const segs = [...strip.children];
  segs[0].style.flexGrow = d.hits; segs[0].style.background = 'var(--s-3)';
  reasons.forEach((x, i) => { segs[i + 1].style.flexGrow = x.n; segs[i + 1].style.background = colors[x.reason]; });
  fill(box, h('div', { class: 'card' },
    h('h2', {}, 'Why aren’t more answers from the cache?'),
    h('p', {}, h('b', {}, fmtPct(d.hits / total)), ' of the lookups that could use the cache were answered from it', r !== range ? ' (last 7 days)' : '', '. The other ', fmtNum(d.misses), ' went upstream, for these reasons:'),
    strip,
    h('div', { class: 'cache-reasons' }, reasons.map(x => {
      const [title, about, hint] = CACHE_REASONS[x.reason] || [x.reason, '', () => ''];
      const tip = hint(d.cache, multi);
      return h('details', {},
        h('summary', {}, h('span', { class: 'dot' }), ' ', h('b', {}, title), ' ', h('span', { class: 'muted' }, fmtNum(x.n), ' · ', fmtPct(x.n / total), ' of lookups')),
        h('p', { class: 'small' }, about, tip ? [' ', h('span', { class: 'muted' }, tip)] : null),
        x.domains.length ? h('table', { class: 'top' }, h('tbody', {}, x.domains.map(m => h('tr', {},
          h('td', {}, h('button', { class: 'link mono', type: 'button', onclick: () => domainDialog(m.name, r) }, m.name)),
          h('td', { class: 'num nowrap muted small' }, m.ttl ? 'kept ' + (m.ttl < 60 ? m.ttl + ' s' : fmtDur(m.ttl)) : ''),
          h('td', { class: 'num' }, fmtNum(m.n)))))) : null);
    })),
    h('p', { class: 'muted small' }, 'Each lookup that went upstream is compared with the same name’s earlier lookups on the same server. ',
      isAdmin() ? ['Cache settings are under ', h('a', { href: '#/upstream?card=cache' }, 'Upstream & cache'), '.'] : '')), fillCard);
  box.querySelectorAll('.cache-reasons summary .dot').forEach((dot, i) => { dot.style.background = colors[reasons[i].reason]; });
}

// MISS_COLORS match the cache report's strip.
const MISS_COLORS = { first: 'var(--s-4)', short: 'var(--s-blocked)', expired: 'var(--s-allowed)', early: 'var(--warn)', failed: 'var(--bad)', unknown: 'var(--muted)' };

// causeList shows what was checked for a slow spell: the likely causes
// first, then what looked normal.
function causeList(findings) {
  if (!findings.length) return null;
  const LEVELS = { likely: ['Likely', 'bad'], possible: ['Possible', 'warn'], fine: ['Normal', 'ok'], unknown: ['Unknown', ''] };
  const item = (f) => h('li', {}, h('span', { class: 'badge ' + LEVELS[f.level][1] }, LEVELS[f.level][0]), ' ', h('b', {}, f.title),
    f.detail ? h('div', { class: 'small muted' }, f.detail) : null);
  const top = findings.filter(f => f.level === 'likely' || f.level === 'possible'), rest = findings.filter(f => !top.includes(f));
  return h('div', { class: 'causes' },
    h('h3', {}, 'Likely cause'),
    top.length ? h('ul', { class: 'plain anomalies' }, top.map(item)) : h('p', { class: 'muted' }, 'Nothing stood out: upstream servers, the network and the machine all looked normal for that time.'),
    rest.length ? h('details', { class: 'small', open: !top.length }, h('summary', {}, 'Also checked (', rest.length, ')'), h('ul', { class: 'plain anomalies' }, rest.map(item))) : null,
    h('p', { class: 'muted small' }, 'Compared with the 7 days before, from each server’s upstream timings, cache answer times and machine load (sampled once a minute).'));
}

// slowDialog lists the lookups behind a "Slow lookups" or "Upstream server
// slow" warning: what was slow, which devices asked, and why the cache
// couldn't answer.
async function slowDialog(a, step, multi) {
  const body = h('div', {}, h('p', { class: 'muted' }, 'Finding the slow lookups…'));
  const d = dialog(a.server ? 'Slow answers from ' + upstreamLabel(a.server) : 'Slow lookups', [body, h('div', { class: 'actions' }, h('button', { type: 'button', onclick: () => d.close() }, 'Close'))]);
  d.classList.add('wide', 'slow');
  const from = a.t, to = a.end + step;
  let minMs = a.slow_ms, client = '', clientName = '';
  const load = async () => {
    const u = new URLSearchParams({ from: String(from), to: String(to), min_ms: String(minMs) });
    if (a.node) u.set('node', a.node);
    if (a.server) u.set('server', a.server);
    if (client) u.set('client', client);
    let r;
    try { r = await api('GET', '/analytics/slow?' + u); } catch (e) { fill(body, msg('err', e.message)); return; }
    const when = bucketLabel(from, step, true) + (a.end !== a.t ? ' – ' + bucketLabel(to, step, true) : '');
    const devName = (addr) => r.device_names[addr] || addr;
    const devOf = (x) => x.label || x.key;
    const at = (t) => new Date(t / 1000).toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' });
    const secs = (n) => n < 60 ? n + ' s' : n < 3600 ? Math.round(n / 60) + ' min' : fmtDur(n);
    const why = (x) => {
      const prev = x.prev_ago ? 'last looked up ' + secs(x.prev_ago) + ' before' + (x.prev_ttl !== undefined ? ', kept ' + secs(x.prev_ttl) : '') : '';
      switch (x.miss) {
        case 'first': return 'Not looked up on ' + (multi ? x.node : 'this server') + ' in the day before';
        case 'early': return 'Should still have been cached: ' + prev;
        default: return prev;
      }
    };
    const thresholds = [...new Set([a.slow_ms, 100, 250, 500, 1000])].filter(Boolean).sort((x, y) => x - y);
    const pick = h('select', { 'aria-label': 'Slower than', onchange: (ev) => { minMs = Number(ev.target.value); load(); } },
      thresholds.map(t => h('option', { value: t, selected: t === minMs }, fmtMs(t))));
    const total = r.rows.length;
    const reasons = r.reasons.filter(x => x.key);
    const strip = h('div', { class: 'cache-strip', role: 'img', 'aria-label': 'Why the slow lookups missed the cache' }, reasons.map(x => h('span', { title: (CACHE_REASONS[x.key] || [x.key])[0] + ': ' + fmtNum(x.n) })));
    [...strip.children].forEach((sp, i) => { sp.style.flexGrow = reasons[i].n; sp.style.background = MISS_COLORS[reasons[i].key] || 'var(--muted)'; });
    const small = (title, rows, cell) => rows.length ? h('div', {}, h('h3', {}, title), h('table', { class: 'top' }, h('tbody', {}, rows.map(x => h('tr', {},
      h('td', {}, cell(x)), h('td', { class: 'num muted small' }, 'avg ', fmtMs(x.avg_ms)), h('td', { class: 'num' }, fmtNum(x.n))))))) : null;
    fill(body,
      h('p', {}, when, a.server ? [' · ', upstreamLabel(a.server)] : null, a.node && multi ? [' · on ', h('b', {}, a.node)] : null,
        client ? [' · ', h('b', {}, clientName), ' ', h('button', { class: 'link', type: 'button', onclick: () => { client = ''; load(); } }, 'All devices')] : null),
      !r.detail ? msg('warn', 'Individual queries aren’t kept (System → General → Query history), so there is nothing to list.')
        : h('p', {}, h('b', {}, fmtNum(r.slow)), ' of ', plural(r.lookups, 'lookup', 'lookups'), a.server ? ' it answered' : ' that went upstream', ' took ', pick, ' or more',
          r.lookups ? [' (average lookup ', fmtMs(r.avg_ms), ')'] : null, '.',
          r.slow > total ? h('span', { class: 'muted' }, ' The slowest ', fmtNum(total), ' are below.') : null),
      causeList(r.findings || []),
      total ? [
        h('h3', {}, 'Why the cache couldn’t answer'),
        strip,
        h('div', { class: 'cache-reasons' }, reasons.map((x, i) => {
          const [title, about, hint] = CACHE_REASONS[x.key] || [x.key, '', () => ''];
          const tip = hint(r.cache, multi);
          return h('details', {},
            h('summary', {}, h('span', { class: 'dot' }), ' ', h('b', {}, title), ' ', h('span', { class: 'muted' }, fmtNum(x.n), ' · ', fmtPct(x.n / total))),
            h('p', { class: 'small' }, x.key === 'first' ? 'Not looked up on that server in the day before, so it wasn’t in the cache.' : about, tip ? [' ', h('span', { class: 'muted' }, tip)] : null));
        })),
        h('div', { class: 'dp-grid' },
          small('Devices', r.devices, x => client ? devOf(x) : h('button', { class: 'link', type: 'button', title: 'Only this device', onclick: () => { client = x.device || x.key; clientName = devOf(x); load(); } }, devOf(x))),
          small('Domains', r.domains, x => h('button', { class: 'link mono', type: 'button', onclick: () => domainDialog(x.key, '24h') }, x.key)),
          a.server ? null : small('Answered by', r.upstreams, x => upstreamLabel(x.key))),
        h('h3', {}, 'Slowest lookups'),
        h('div', { class: 'scroll' }, h('table', { class: 'slow-rows' },
          h('thead', {}, h('tr', {}, h('th', {}, 'When'), h('th', {}, 'Device'), h('th', {}, 'Domain'), h('th', { class: 'num' }, 'Took'), h('th', {}, 'Why not cached'))),
          h('tbody', {}, r.rows.map(x => h('tr', {},
            h('td', { class: 'nowrap small' }, at(x.t), multi && !a.node ? h('div', { class: 'muted' }, x.node) : null),
            h('td', { class: 'small' }, devName(x.client)),
            h('td', {}, h('button', { class: 'link mono', type: 'button', onclick: () => domainDialog(x.name, '24h') }, x.name),
              h('div', { class: 'muted small' }, x.type, x.result === 'failed' ? ' · failed (' + x.rcode + ')' : x.rcode !== 'NOERROR' ? ' · ' + x.rcode : '',
                !a.server && x.upstream ? ' · ' + upstreamLabel(x.upstream) : '')),
            h('td', { class: 'num nowrap' }, fmtMs(x.ms)),
            h('td', { class: 'small' }, h('span', { class: 'dot' }), ' ', (CACHE_REASONS[x.miss] || [x.miss || '—'])[0],
              why(x) ? h('div', { class: 'muted' }, why(x)) : null)))))),
        h('p', { class: 'muted small' }, 'Each lookup is compared with the same name’s last lookup on the same server. Times are from receiving the query to having the answer, so they include waiting on upstream servers.'),
      ] : r.detail ? h('p', { class: 'muted' }, 'None that slow in this period.') : null,
      coverage(r.nodes));
    body.querySelectorAll('.cache-reasons summary .dot').forEach((dot, i) => { dot.style.background = MISS_COLORS[reasons[i].key] || 'var(--muted)'; });
    body.querySelectorAll('.slow-rows tbody .dot').forEach((dot, i) => { dot.style.background = MISS_COLORS[r.rows[i].miss] || 'var(--muted)'; });
  };
  load();
}

async function performancePage(main) {
  const params = hashParams();
  const st = { range: RANGES[params.get('range')] ? params.get('range') : '24h' };
  const body = h('div', {}, h('p', { class: 'muted' }, 'Loading…'));
  const rangeBtns = rangeSeg(Object.keys(RANGES), st.range, (k) => {
    st.range = k;
    history.replaceState(null, '', '#/performance' + (k !== '24h' ? '?range=' + k : ''));
    load();
  });
  const clearBtn = clearHistoryButton('performance', 'Clear performance stats',
    'Clear performance stats on every server? Response times, upstream timings and the warnings based on them start again from now. The query history is kept, and so are the slowest domains and device tables, which come from it.', () => load());
  page(main, 'Performance', h('p', { class: 'muted' }, 'How quickly DNServ answers, how your upstream servers are doing, and anything out of the ordinary.'), h('div', { class: 'row spread' }, rangeBtns, clearBtn), body);

  const load = async () => {
    let r;
    try { r = await api('GET', '/analytics/performance?' + new URLSearchParams({ range: st.range })); } catch (e) { fill(body, msg('err', e.message)); return; }
    // Only compare tiles with the week before, not with this period itself.
    const v = r.view, s = v.summary, u = v.usual_from === 'before' ? v.usual : null;
    const from = Math.floor(new Date(r.from).getTime() / 1000), to = Math.floor(new Date(r.to).getTime() / 1000);
    const tile = (label, value, note, title) => h('div', { class: 'tile', title }, h('div', { class: 'label' }, label), h('div', { class: 'value' }, value), note ? h('div', { class: 'small' }, note) : null);
    const multiNode = (r.nodes || []).length > 1;
    const cacheBox = h('div');
    if (r.detail) cacheReport(cacheBox, st.range, multiNode);
    const usualWhat = v.usual_from === 'before' ? 'Compared with the 7 days before.' : v.usual_from === 'period' ? 'Compared with a typical ' + (r.step >= 86400 ? 'day' : r.step >= 3600 ? (r.step > 3600 ? r.step / 3600 + ' hours' : 'hour') : (r.step / 60) + ' minutes') + ' in this period.' : 'Not enough history yet to say what is usual.';
    fill(body,
      !r.stats && !r.detail ? msg('warn', 'Query history is turned off, so there is nothing to show. ' + (isAdmin() ? 'Turn it on under System → General → Query history.' : 'An admin can turn it on.')) : null,
      coverage(r.nodes),
      v.anomalies.length ? h('div', { class: 'card' }, h('h2', {}, 'Unusual ', h('span', { class: 'muted small' }, v.anomalies.length === 1 ? '1 thing' : v.anomalies.length + ' things')),
        h('ul', { class: 'plain anomalies' }, v.anomalies.slice(0, 20).map(a => h('li', {},
          h('span', { class: 'badge ' + (a.severity === 'bad' ? 'bad' : 'warn') }, a.title), ' ',
          h('span', { class: 'muted small' }, bucketLabel(a.t, r.step, true), a.end !== a.t ? ' – ' + bucketLabel(a.end + r.step, r.step, true) : ''),
          a.server ? h('span', { class: 'small' }, ' · ', upstreamLabel(a.server)) : null,
          multiNode && a.node ? h('span', { class: 'muted small' }, ' · from ', a.node) : null,
          h('div', { class: 'small' }, a.detail,
            a.slow_ms && can('querylog.view') ? [' ', h('button', { class: 'link', type: 'button', onclick: () => slowDialog(a, r.step, multiNode) }, 'See the lookups')] : null)))),
        v.anomalies.length > 20 ? h('p', { class: 'muted small' }, 'And ', v.anomalies.length - 20, ' more.') : null)
        : s.queries ? msg('ok', 'Nothing unusual in this period. ' + usualWhat) : null,
      h('div', { class: 'grid' },
        tile('Median response', fmtQ(s.p50_ms), u ? usualNote(s.p50_ms, u.p50_ms, fmtMs, true) : null, 'Half of all queries were answered faster than this.'),
        tile('95% answered within', fmtQ(s.p95_ms), u ? usualNote(s.p95_ms, u.p95_ms, fmtMs, true) : null, '1 in 20 queries took longer than this.'),
        tile('Average response', fmtMs(s.avg_ms), [fmtNum(s.queries), ' queries'], 'Includes cached and blocked answers.'),
        tile('Lookups (not cached), median', s.lookups ? fmtQ(s.lookup_p50_ms) : '—', s.lookups ? ['95% within ', fmtQ(s.lookup_p95_ms), ' · average ', fmtMs(s.lookup_avg_ms), u && u.lookups ? [' · ', usualNote(s.lookup_p95_ms, u.lookup_p95_ms, fmtMs, true)] : null] : 'none', 'Queries DNServ had to ask an upstream server about.'),
        tile('Answered from cache', fmtPct(s.cache_hit), u ? usualNote(s.cache_hit, u.cache_hit, fmtPct, false) : null, 'Of the queries that weren’t blocked or local names.'),
        tile('Failed (SERVFAIL)', fmtNum(s.failed), [fmtPct(s.fail_rate), u ? [' · ', usualNote(s.fail_rate, u.fail_rate, fmtPct, true)] : null])),
      h('div', { class: 'card' }, h('h2', {}, 'Response times'), s.queries ? latencyChart(v, r.step, from, to, v.anomalies.filter(a => !a.server)) : h('p', { class: 'muted' }, 'No queries in this period.'),
        s.queries ? h('p', { class: 'muted small' }, 'Times are measured inside DNServ, from receiving a query to having the answer ready. ', usualWhat) : null),
      cacheBox,
      h('div', { class: 'card' }, h('h2', {}, 'Upstream servers'),
        !v.upstreams.length ? h('p', { class: 'muted' }, 'No upstream lookups in this period.') : h('div', { class: 'scroll' }, h('table', {},
          h('thead', {}, h('tr', {}, multiNode ? h('th', {}, 'Server') : null, h('th', {}, 'Upstream'), h('th', { class: 'num' }, 'Tries'), h('th', { class: 'num' }, 'Average'), h('th', { class: 'num' }, 'Median'), h('th', { class: 'num' }, '95%'), h('th', { class: 'num' }, 'Slowest'), h('th', { class: 'num' }, 'Timeouts'), h('th', { class: 'num' }, 'Errors'))),
          h('tbody', {}, v.upstreams.map(x => h('tr', {},
            multiNode ? h('td', {}, x.node) : null,
            h('td', { title: x.server }, upstreamLabel(x.server), x.servfail ? h('div', { class: 'muted small' }, fmtNum(x.servfail), ' SERVFAIL answers') : null),
            h('td', { class: 'num' }, fmtNum(x.tries)),
            h('td', { class: 'num' }, x.answered ? fmtMs(x.avg_ms) : '—', x.usual_avg_ms ? h('div', { class: 'small' }, usualNote(x.avg_ms, x.usual_avg_ms, fmtMs, true)) : null),
            h('td', { class: 'num' }, x.answered ? fmtQ(x.p50_ms) : '—'),
            h('td', { class: 'num' }, x.answered ? fmtMs(x.p95_ms) : '—'),
            h('td', { class: 'num' }, x.answered ? fmtMs(x.max_ms) : '—'),
            h('td', { class: 'num' + (x.timeouts ? ' worse' : '') }, fmtNum(x.timeouts)),
            h('td', { class: 'num' + (x.errors ? ' worse' : '') }, fmtNum(x.errors))))))),
        v.upstreams.length ? h('p', { class: 'muted small' }, 'Each server measures its own path to the upstream. Prefetches of popular names count here too.') : null),
      h('div', { class: 'cols' },
        h('div', { class: 'card' }, h('h2', {}, 'How long queries took'), distChart(v.dist) || h('p', { class: 'muted' }, 'No queries in this period.')),
        h('div', { class: 'card' }, h('h2', {}, 'By record type'), !v.types.length ? h('p', { class: 'muted' }, 'No queries in this period.') : h('table', { class: 'top' },
          h('thead', {}, h('tr', {}, h('th', {}, 'Type'), h('th', { class: 'num' }, 'Queries'), h('th', { class: 'num' }, 'Average'), h('th', { class: 'num' }, '95%'))),
          h('tbody', {}, v.types.slice(0, 12).map(t => h('tr', {}, h('td', { class: 'mono' }, t.type), h('td', { class: 'num' }, fmtNum(t.queries)), h('td', { class: 'num' }, fmtMs(t.avg_ms)), h('td', { class: 'num' }, fmtMs(t.p95_ms)))))))),
      h('div', { class: 'cols' },
        h('div', { class: 'card' }, h('h2', {}, 'Slowest domains to look up'), !r.domains.length ? h('p', { class: 'muted' }, r.stats ? 'Nothing yet.' : 'Needs hourly history (System → General → Query history).') : h('table', { class: 'top' },
          h('thead', {}, h('tr', {}, h('th', {}, 'Domain'), h('th', { class: 'num' }, 'Average'), h('th', { class: 'num' }, 'Lookups'))),
          h('tbody', {}, r.domains.map(d => h('tr', {}, h('td', {}, h('button', { class: 'link mono', type: 'button', onclick: () => domainDialog(d.key, st.range) }, d.key)),
            h('td', { class: 'num' }, fmtMs(d.lookup_avg_ms)), h('td', { class: 'num' }, fmtNum(d.lookups)))))),
          r.domains.length ? h('p', { class: 'muted small' }, 'Average time to look up each domain when it wasn’t cached (3 lookups or more). Slow ones are often far away or have slow name servers.') : null),
        r.devices ? h('div', { class: 'card' }, h('h2', {}, 'Devices'), !r.devices.length ? h('p', { class: 'muted' }, 'Nothing yet.') : h('div', { class: 'scroll' }, h('table', { class: 'top' },
          h('thead', {}, h('tr', {}, h('th', {}, 'Device'), h('th', { class: 'num' }, 'Queries'), h('th', { class: 'num' }, 'From cache'), h('th', { class: 'num' }, 'Lookup avg'), h('th', { class: 'num' }, 'Failed'))),
          h('tbody', {}, r.devices.slice(0, 20).map(d => h('tr', {},
            h('td', {}, h('a', { href: '#/analytics?' + new URLSearchParams({ client: d.device || d.addrs[0], range: st.range }) }, d.label || d.addrs[0]), d.label ? h('div', { class: 'muted small' }, d.addrs.join(', ')) : null),
            h('td', { class: 'num' }, fmtNum(d.queries)), h('td', { class: 'num' }, fmtPct(d.cache_hit)), h('td', { class: 'num' }, d.lookups ? fmtMs(d.lookup_avg_ms) : '—'),
            h('td', { class: 'num' + (d.failed ? ' worse' : '') }, fmtNum(d.failed))))))),
          h('p', { class: 'muted small' }, 'A device with few cache hits is asking for many different names, which makes its browsing feel slower.')) : null));
  };
  await load();
  timer = setInterval(() => { if (!document.hidden && !document.querySelector('dialog[open]')) load(); }, 30000);
}

// listLabel names where a block came from.
function listLabel(k) { return k === 'Custom rules' ? 'Your custom rules' : k || 'Other (device group rules)'; }

// topListsCard shows which lists blocked the most.
function topListsCard(rows, range, link) {
  if (!rows || !rows.length) return null;
  const total = rows.reduce((a, r) => a + r.total, 0);
  return h('div', { class: 'card d-top' },
    h('div', { class: 'row spread' }, h('h2', {}, 'Top blocking lists'), link ? h('a', { href: '#/analytics', class: 'small' }, 'Analytics') : null),
    h('table', { class: 'top' }, h('tbody', {}, rows.map(r => h('tr', {},
      h('td', {}, listLabel(r.key), bar(r.total, rows[0].total)),
      h('td', { class: 'num' }, fmtNum(r.total), h('div', { class: 'muted small' }, fmtPct(r.total / total))))))),
    h('p', { class: 'muted small' }, RANGES[range], '. Each block counts for the list whose rule matched first.'));
}

// dashboardExtras adds the last hour's response times and the top
// blocking lists to the dashboard.
async function dashboardExtras(box, range) {
  range = range || '24h';
  const [perf, lists, doms, blk] = await Promise.all([
    api('GET', '/analytics/performance?range=1h').catch(() => null),
    api('GET', '/analytics/top?by=lists&range=' + range + '&limit=6').catch(() => null),
    api('GET', '/analytics/top?by=allowed&range=' + range + '&limit=6').catch(() => null),
    api('GET', '/analytics/top?by=blocked&range=' + range + '&limit=6').catch(() => null)]);
  const cards = [];
  // Top domains and top blocked side by side, as AdGuard Home and NextDNS
  // show them; a name opens the same domain details as on Analytics.
  const topCard = (cls, title, rows, blocked) => (rows && rows.length ? h('div', { class: 'card ' + cls },
    h('div', { class: 'row spread' }, h('h2', {}, title), h('a', { href: '#/analytics' + (range === '24h' ? '' : '?range=' + range), class: 'small' }, 'More')),
    h('table', { class: 'top' }, h('tbody', {}, rows.map(r => h('tr', {},
      h('td', {}, h('button', { class: 'link mono', type: 'button', onclick: () => domainDialog(r.key, range) }, r.key), ' ', riskBadge(r.risk),
        blocked && r.list ? h('div', { class: 'muted small' }, listLabel(r.list)) : null, bar(r.total, rows[0].total, blocked)),
      h('td', { class: 'num' }, fmtNum(r.total))))))) : null);
  // A card whose data didn't load this time keeps what it showed before.
  const old = (cls) => box.querySelector('.card.' + cls + ':not(.skel)');
  const dc = doms ? topCard('d-domains', 'Top domains', doms.rows, false) : old('d-domains');
  const bc = blk ? topCard('d-blocked', 'Top blocked', blk.rows, true) : old('d-blocked');
  if (dc) cards.push(dc);
  if (bc) cards.push(bc);
  if (perf && perf.view.summary.queries) {
    const s = perf.view.summary, an = perf.view.anomalies;
    const stat = (label, value) => h('div', {}, h('div', { class: 'muted small' }, label), h('div', { class: 'big' }, value));
    cards.push(h('div', { class: 'card d-perf' },
      h('div', { class: 'row spread' }, h('h2', {}, 'Response times, last hour'), h('a', { href: '#/performance', class: 'small' }, 'Performance')),
      h('div', { class: 'stats' }, stat('Median', fmtQ(s.p50_ms)), stat('95% within', fmtQ(s.p95_ms)), stat('Lookups, median', s.lookups ? fmtQ(s.lookup_p50_ms) : '—'), stat('From cache', fmtPct(s.cache_hit))),
      // Median and 95% are of every answer, mostly cached ones; lookups
      // are the few the cache couldn't answer, whose average a handful of
      // slow ones pull well above the median.
      s.lookups ? h('p', { class: 'muted small' }, fmtNum(s.lookups), ' lookups the cache couldn’t answer: half within ', fmtQ(s.lookup_p50_ms), ', 95% within ', fmtQ(s.lookup_p95_ms), ', average ', fmtMs(s.lookup_avg_ms), '.') : null,
      an.length ? h('div', { class: 'msg ' + (an.some(a => a.severity === 'bad') ? 'err' : 'warn') }, h('b', {}, an[0].title), ' ', an[0].detail, an.length > 1 ? [' ', h('a', { href: '#/performance?range=1h' }, '+', an.length - 1, ' more')] : null)
        : h('p', { class: 'muted small' }, 'Nothing unusual.')));
  } else if (!perf && old('d-perf')) {
    cards.push(old('d-perf'));
  }
  const lc = lists ? topListsCard(lists.rows, range, true) : old('d-top');
  if (lc) cards.push(lc);
  patch(box, cards);
}

// ---------- settings ----------

async function settings(main, key) {
  const title = key ? ROUTES.find(r => r.path === key).title : 'Settings';
  // want says whether this page shows a card; add tags it so links can
  // point at it (#/upstream?card=cache).
  const want = (k) => !key || SETTINGS_PAGES[key].includes(k);
  const add = (k, el) => { if (want(k) && el) { el.id = 'card-' + k; sections.push(el); } };
  page(main, title, h('p', { class: 'muted' }, 'Loading…'));
  let s;
  try { s = await api('GET', '/settings'); } catch (e) { return page(main, title, msg('err', e.message)); }
  const eff = s.effective, saved = s.saved || {};
  const sections = [];

  // Fields changed in the dashboard get a "changed" badge and, for admins,
  // a way back to the default.
  const origin = (...fields) => {
    const set = fields.filter(f => saved[f] !== undefined && saved[f] !== null);
    if (!set.length) return null;
    return h('span', {}, h('span', { class: 'badge' }, 'changed'),
      isAdmin() ? h('button', { class: 'link small', type: 'button', onclick: async () => {
        if (!(await ask('Go back to the default for this section?', 'Reset', false))) return;
        try { await api('POST', '/settings/reset', { fields: set }); route(); } catch (e) { toast(e.message, 'err'); }
      } }, 'reset to default') : null);
  };
  // save sends only the fields that differ from what's in force, so
  // untouched values keep following the config file.
  const save = async (patch, current) => {
    for (const k of Object.keys(patch)) {
      if (JSON.stringify(patch[k]) === JSON.stringify(current[k])) delete patch[k];
    }
    if (!Object.keys(patch).length) return 'Nothing changed.';
    await api('PATCH', '/settings', patch);
    setTimeout(route, 900);
    return 'Saved. Changes apply right away.';
  };
  const norm = (a) => (a || []);

  if (can('upstream.manage') && want('upstream')) {
    const u = eff.Upstream;
    let tunnelOK = true;
    try { const st = await api('GET', '/status'); tunnelOK = st.tunnel_interface_present !== false || u.Mode === 'tunnel'; } catch (_) { /* keep enabled */ }
    const prov = providerFor(u.Servers);
    const servers = h('textarea', { id: 'servers', name: 'servers', spellcheck: 'false', class: 'short' }, (u.Servers || []).join('\n'));
    // Plain servers are fine on your own network (your own Unbound, say),
    // but the mode no longer promises encryption, so say which aren't.
    const plainNote = h('p', { class: 'small warn-text' });
    const showPlain = () => {
      const plain = lines(servers.value).filter(x => !/^(https|tls|quic):\/\//.test(x));
      plainNote.textContent = plain.length ? 'Not encrypted: ' + plain.join(', ') + '. Fine for a resolver on your own network; anywhere else your ISP can see and change these lookups.' : '';
    };
    servers.addEventListener('input', showPlain);
    showPlain();
    const custom = h('div', { hidden: prov !== 'custom' },
      h('label', { for: 'servers' }, 'Your servers, one per line'), servers,
      h('p', { class: 'muted small' }, 'https://\u2026/dns-query for DNS over HTTPS (encrypted), tls://name for DNS over TLS (encrypted), quic://name for DNS over QUIC (encrypted), or udp://192.168.1.2 for plain DNS to a resolver on your network.'), plainNote);
    const picker = h('select', { id: 'provider', name: 'provider', onchange: (ev) => {
      custom.hidden = ev.target.value !== 'custom';
      if (PROVIDERS[ev.target.value]) servers.value = PROVIDERS[ev.target.value].servers.join('\n');
    } }, Object.entries(PROVIDERS).map(([k, p]) => h('option', { value: k, selected: prov === k }, p.name + ' \u2014 ' + p.note)),
      h('option', { value: 'custom', selected: prov === 'custom' }, 'Custom servers\u2026'));
    const strategies = {
      fastest: 'Fastest: ask the quickest server, the others if it fails (recommended)',
      in_order: 'In order: the first server, the others only if it fails',
      round_robin: 'Round robin: take turns, spreading the load evenly',
      parallel: 'All at once: ask every server, use the first answer (more traffic)',
    };
    const strategy = h('select', { id: 'strategy', name: 'strategy' }, Object.entries(strategies).map(([k, t]) => h('option', { value: k, selected: (u.Strategy || 'fastest') === k }, t)));
    const fwd = h('div', { class: 'indent', hidden: u.Mode === 'recursive' },
      h('label', { for: 'provider' }, u.Mode === 'tunnel' ? 'Resolver (used only while the VPN is down)' : 'Resolver'), picker, custom,
      h('label', { for: 'strategy' }, 'With more than one server'), strategy,
      h('p', { class: 'muted small' }, 'A server that fails or times out is skipped for 30 seconds, whichever you pick.'));
    const dnssecBox = h('input', { type: 'checkbox', id: 'dnssec', name: 'dnssec', checked: !!u.DNSSEC });
    const dnssec = h('div', { hidden: u.Mode !== 'forward' },
      h('label', { class: 'inline' }, dnssecBox, 'Check DNSSEC signatures here too'),
      h('p', { class: 'muted small' }, 'The servers above already check signatures. With this on, DNServ checks them again with its bundled Unbound, so a forged answer is refused even if one of those servers, or the network on the way, can\u2019t be trusted. Adds a little work to lookups that aren\u2019t cached. Domains on the Local names page that have their own DNS servers are not checked.'));
    fwd.append(dnssec);
    const tunnelOpts = h('details', { class: 'indent', open: u.Mode === 'tunnel', hidden: u.Mode !== 'tunnel' }, h('summary', {}, 'VPN options'),
      h('label', { for: 'tif' }, 'VPN network interface'),
      h('input', { id: 'tif', name: 'tif', type: 'text', value: u.Tunnel.Interface || '' }),
      h('label', { for: 'egress' }, 'Expected VPN exit addresses (optional, one per line)'),
      h('textarea', { id: 'egress', name: 'egress', spellcheck: 'false', class: 'short' }, (u.Tunnel.ExpectedEgress || []).join('\n')),
      h('label', { for: 'ondown' }, 'If the VPN goes down'),
      h('select', { id: 'ondown', name: 'ondown' },
        h('option', { value: 'forward', selected: u.Tunnel.OnDown === 'forward' }, 'Keep working by forwarding to the resolver above until it is back'),
        h('option', { value: 'block', selected: u.Tunnel.OnDown === 'block' }, 'Stop answering (never send a lookup outside the VPN)')));
    const modeChoice = (m) => {
      const disabled = m === 'tunnel' && !tunnelOK;
      return h('label', { class: 'choice' + (disabled ? ' disabled' : '') },
        h('input', { type: 'radio', name: 'mode', value: m, checked: u.Mode === m, disabled, onchange: () => {
          fwd.hidden = m === 'recursive'; tunnelOpts.hidden = m !== 'tunnel'; dnssec.hidden = m !== 'forward';
        } }),
        h('span', {}, h('b', {}, MODES[m].title.replace(' (recommended)', '')), h('span', { class: 'muted small' }, ' ' + MODES[m].note),
          disabled ? h('span', { class: 'small warn-text' }, ' Needs the VPN setup in deploy/docker-compose.tunnel.yml; no VPN connection was found.') : null));
    };
    add('upstream', h('div', { class: 'card' },
      h('h2', {}, 'Upstream ', origin('upstream_mode', 'upstream_servers', 'upstream_strategy', 'upstream_dnssec', 'tunnel_interface', 'tunnel_expected_egress', 'tunnel_on_down')),
      h('p', { class: 'muted' }, 'How DNServ looks up the domains it doesn\u2019t block.'),
      form({ 'data-track': true }, [
        h('div', { class: 'choices' }, ['forward', 'recursive', 'tunnel'].map(modeChoice)),
        fwd, tunnelOpts,
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save')),
      ], (f) => save({
        upstream_mode: f.querySelector('input[name=mode]:checked').value, upstream_servers: lines(servers.value), upstream_strategy: val(f, 'strategy'), upstream_dnssec: dnssecBox.checked,
        tunnel_interface: val(f, 'tif').trim(), tunnel_expected_egress: lines(val(f, 'egress')), tunnel_on_down: val(f, 'ondown'),
      }, {
        upstream_mode: u.Mode, upstream_servers: norm(u.Servers), upstream_strategy: u.Strategy || 'fastest', upstream_dnssec: !!u.DNSSEC,
        tunnel_interface: u.Tunnel.Interface || '', tunnel_expected_egress: norm(u.Tunnel.ExpectedEgress), tunnel_on_down: u.Tunnel.OnDown,
      }))));
  }

  if (can('upstream.manage') && eff.Cache && eff.Cache.Enabled) {
    const cc = eff.Cache;
    add('cache', h('div', { class: 'card' },
      h('h2', {}, 'Cache ', origin('cache_size')),
      form({ 'data-track': true }, [
        h('label', { for: 'csize' }, 'Answers each server keeps in its cache'),
        h('input', { id: 'csize', name: 'csize', type: 'number', min: 1000, max: 5000000, step: 1000, value: cc.MaxEntries }),
        h('p', { class: 'muted small' }, 'Each answer takes roughly 0.5 to 1 KB of memory, so 100,000 answers use up to about 100 MB. A bigger cache answers more from memory; ',
          h('a', { href: '#/performance' }, 'Performance'), ' shows how full it is. Changes apply right away, without a restart.'),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save')),
      ], (f) => save({ cache_size: Number(val(f, 'csize')) }, { cache_size: cc.MaxEntries }))));
  }

  if (can('lists.manage')) {
    const fl = eff.Filtering;
    // Which groups pick each list for themselves, shown beside it.
    const groupsP = api('GET', '/groups').then(r => r.groups || []).catch(() => []);
    const usedBy = (td, url) => groupsP.then(gs => {
      const names = gs.filter(g => g.list_mode === 'choose' && (g.lists || []).includes(url)).map(g => g.name);
      fill(td, names.length ? h('span', { class: 'small' }, names.join(', ')) : h('span', { class: 'muted small' }, '\u2014'));
    });
    const listEditor = (name, items) => {
      const body = h('tbody');
      const addRow = (l) => {
        const groupsTd = h('td', { class: 'nowrap' });
        if (l.url) usedBy(groupsTd, l.url);
        body.append(h('tr', {},
          h('td', {}, h('input', { type: 'checkbox', 'data-f': 'enabled', checked: l.enabled, 'aria-label': 'On for the household' })),
          h('td', {}, h('input', { type: 'text', 'data-f': 'name', value: l.name, 'aria-label': 'Name' })),
          h('td', {}, h('input', { type: 'text', 'data-f': 'url', value: l.url, 'aria-label': 'URL', spellcheck: 'false' })),
          groupsTd,
          h('td', {}, h('button', { type: 'button', class: 'link danger', onclick: (ev) => ev.target.closest('tr').remove() }, 'Remove'))));
      };
      (items || []).forEach(addRow);
      const presets = name === 'lists' ? h('select', { 'aria-label': 'Add a known list', onchange: (ev) => {
        const p = PRESET_LISTS.find(x => x.url === ev.target.value);
        if (p) addRow({ name: p.name, url: p.url, enabled: true });
        ev.target.value = '';
      } }, h('option', { value: '' }, 'Add a known list…'), PRESET_LISTS.map(p => h('option', { value: p.url }, p.name))) : null;
      const el = h('div', { 'data-list': name },
        h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', { title: 'On for devices that follow the household settings' }, 'On'), h('th', {}, 'Name'), h('th', {}, 'URL or file path'),
          h('th', { title: 'Device groups that choose this list for themselves' }, 'Groups'), h('th', {}))), body)),
        h('div', { class: 'row mt-s' },
          h('button', { type: 'button', onclick: () => addRow({ name: '', url: '', enabled: true }) }, 'Add list'), presets));
      const rowOf = (url) => [...body.rows].find(r => r.querySelector('[data-f=url]').value.trim() === url);
      el.enabled = (url) => { const r = rowOf(url); return !!r && r.querySelector('[data-f=enabled]').checked; };
      el.add = (l) => { const r = rowOf(l.url); if (r) r.querySelector('[data-f=enabled]').checked = true; else addRow({ name: l.name, url: l.url, enabled: true }); };
      el.drop = (url) => { let r; while ((r = rowOf(url))) r.remove(); };
      el.read = () => [...body.rows].map(r => ({
        name: r.querySelector('[data-f=name]').value.trim(), url: r.querySelector('[data-f=url]').value.trim(), enabled: r.querySelector('[data-f=enabled]').checked,
      })).filter(l => l.url);
      return el;
    };
    const block = listEditor('lists', fl.Lists), allow = listEditor('allowlists', fl.Allowlists);
    const bp = fl.BlockPage || {};
    const here = dnsAddress();
    const bpNote = h('p', { class: 'small warn-text' });
    const pageOpts = h('div', { class: 'indent', hidden: fl.BlockMode !== 'page' },
      h('label', { for: 'bpv4' }, 'Address that shows the page (IPv4)'),
      h('input', { id: 'bpv4', name: 'bpv4', type: 'text', spellcheck: 'false', value: bp.ipv4 || (fl.BlockMode !== 'page' && here.ok && !here.host.includes(':') ? here.host : ''), placeholder: '192.168.1.10' }),
      h('label', { for: 'bpv6' }, 'IPv6 address (optional)'),
      h('input', { id: 'bpv6', name: 'bpv6', type: 'text', spellcheck: 'false', value: bp.ipv6 || '' }),
      h('label', { for: 'bpnote' }, 'Note on the page (optional)'),
      h('textarea', { id: 'bpnote', name: 'bpnote', class: 'short', maxlength: 500, placeholder: 'Ask Sam if you need this site for work.' }, bp.note || ''),
      h('p', { class: 'muted small' }, 'Blocked sites point at this DNServ server, which shows a page saying why. Any of your servers can show it. ',
        h('b', {}, 'Only sites opened over plain http:// show the page.'), ' Most sites use HTTPS, and for those the browser shows its own certificate warning instead, so this is most useful on networks where people should know a block is on purpose. Needs port 80 open to this server: in docker-compose.yml, remove the # in front of the block page line.'),
      bpNote);
    if (fl.BlockMode === 'page') {
      api('GET', '/status').then(st => { if (!st.block_page) bpNote.textContent = 'This server isn\u2019t showing the page: it couldn\u2019t open port 80. Check that nothing else uses it.'; }).catch(() => {});
    }
    add('filtering', h('div', { class: 'card' },
      h('h2', {}, 'Filtering ', origin('filtering_enabled', 'block_mode', 'block_page', 'block_bypass', 'lists', 'allowlists')),
      form({ 'data-track': true }, [
        h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'enabled', checked: fl.Enabled }), 'Filtering on'),
        h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'bypass', checked: fl.BlockBypass }), "Don't let devices skip DNServ (blocks apps' own encrypted DNS and iCloud Private Relay)"),
        h('label', { for: 'bmode' }, 'Blocked domains answer with'),
        h('select', { id: 'bmode', name: 'bmode', onchange: (ev) => { pageOpts.hidden = ev.target.value !== 'page'; } },
          h('option', { value: 'null_ip', selected: fl.BlockMode === 'null_ip' }, '0.0.0.0 / :: (fastest for apps)'),
          h('option', { value: 'nxdomain', selected: fl.BlockMode === 'nxdomain' }, 'Domain does not exist (NXDOMAIN)'),
          h('option', { value: 'refused', selected: fl.BlockMode === 'refused' }, 'Refused'),
          h('option', { value: 'page', selected: fl.BlockMode === 'page' }, 'A page that says the site is blocked')),
        pageOpts,
        h('h3', { class: 'mt' }, 'Protection level'),
        h('p', { class: 'muted small' }, 'The main blocklist, the same choice as in setup. Each level is one of the HaGeZi DNS blocklists, a widely used open-source project; a stronger level is a bigger list. Picking one swaps it in the blocklists below; click Save to use it.'),
        h('div', { class: 'choices' }, LEVELS.map(l => h('label', { class: 'choice' },
          h('input', { type: 'radio', name: 'level', value: l.id, checked: levelOf(fl.Lists) === l.id, onchange: () => {
            LEVELS.forEach(x => { if (x.list) block.drop(x.list.url); });
            if (l.list) block.add(l.list);
          } }),
          h('span', {}, h('b', {}, l.id === 'off' ? 'None' : l.name), h('span', { class: 'muted small' }, ' ' + (l.id === 'off' ? 'No built-in list. Only the lists you add below, and your own rules.' : l.note)), levelSource(l))))),
        h('h3', { class: 'mt' }, 'Categories'),
        h('p', { class: 'muted small' }, 'Tick a category to add its lists to the blocklists below, then Save. Categories stack on top of the protection level, and each list can still be switched off on its own.'),
        bundlePicker(block),
        h('div', { class: 'row spread mt' }, h('h3', {}, 'Blocklists'), updateListsButton()), block,
        h('p', { class: 'muted small' }, '“On” is for devices that follow the household settings. A device group can choose its own lists on the ', h('a', { href: '#/devices' }, 'Devices'),
          ' page, including ones switched off here; removing a list here takes it away from those groups too.'),
        h('h3', {}, 'Allowlists'), h('p', { class: 'muted small' }, 'Domains on these lists are never blocked by a blocklist.'), allow,
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save')),
      ], (f) => save({
        filtering_enabled: f.elements.enabled.checked, block_bypass: f.elements.bypass.checked, block_mode: val(f, 'bmode'),
        block_page: val(f, 'bmode') === 'page' ? { ipv4: val(f, 'bpv4').trim(), ipv6: val(f, 'bpv6').trim(), note: val(f, 'bpnote').trim() } : { ipv4: bp.ipv4 || '', ipv6: bp.ipv6 || '', note: bp.note || '' },
        lists: block.read(), allowlists: allow.read(),
      }, {
        filtering_enabled: fl.Enabled, block_bypass: fl.BlockBypass, block_mode: fl.BlockMode,
        block_page: { ipv4: bp.ipv4 || '', ipv6: bp.ipv6 || '', note: bp.note || '' },
        lists: norm(fl.Lists).map(l => ({ name: l.name, url: l.url, enabled: l.enabled })), allowlists: norm(fl.Allowlists).map(l => ({ name: l.name, url: l.url, enabled: l.enabled })),
      }))));
  }

  if (can('lists.manage')) {
    const fl = eff.Filtering;
    const svc = servicePicker(fl.BlockedServices);
    add('services', h('div', { class: 'card' },
      h('h2', {}, 'Blocked services and safe search ', origin('blocked_services', 'safe_search')),
      form({ 'data-track': true }, [
        h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'safe', checked: fl.SafeSearch }),
          'Safe search: Google, Bing and DuckDuckGo only show safe results, and YouTube uses Restricted Mode'),
        h('h3', {}, 'Services blocked for everyone'),
        h('p', { class: 'muted small' }, 'Each one blocks the app and its website. To block a service for some devices only, or at some times, use a group on the ', h('a', { href: '#/devices' }, 'Devices'), ' page. An allow rule of your own still wins.'),
        svc,
        h('h3', { class: 'mt svc-section' }, 'Top-level domains blocked for everyone'),
        h('p', { class: 'muted small' }, 'Blocks every site whose name ends this way, such as all of .zip. It doesn’t depend on where a site is hosted.'),
        svc.tld,
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save')),
      ], (f) => save({ safe_search: f.elements.safe.checked, blocked_services: svc.read() },
        { safe_search: fl.SafeSearch, blocked_services: norm(fl.BlockedServices) }))));
  }

  if (can('rules.edit')) {
    const ta = h('textarea', { name: 'rules', spellcheck: 'false', 'aria-label': 'Custom rules', class: 'tall' }, (eff.Filtering.Rules || []).join('\n'));
    const help = h('div', {},
      h('p', { class: 'muted small' }, h('code', {}, '||ads.example.com^'), ' blocks a domain and its subdomains · ', h('code', {}, '@@||cdn.example.com^'), ' always allows · ',
        h('code', {}, '*.tracker.example'), ' subdomains only · ', h('code', {}, 'exact.example.com'), ' just that name · ',
        h('code', {}, '||ad-*.example.com^'), ' wildcards · ', h('code', {}, '/^ads[0-9]+\\./'), ' regex. Custom rules beat every list.'),
      h('p', { class: 'muted small' }, 'For some devices only, add ', h('code', {}, '$client='), ' with a group, a device name or an address: ',
        h('code', {}, '||tiktok.com^$client=Kids'), ' · ', h('code', {}, "@@||games.example^$client='Living room TV'|192.168.1.20"),
        '. These work like the group’s own rules, even for a group that doesn’t use the household’s rules.'));
    add('rules', h('div', { class: 'card' },
      h('h2', {}, 'Custom rules ', origin('rules')),
      form({ 'data-track': true }, [
        rulesView(ta, help),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save')),
      ], (f) => save({ rules: lines(val(f, 'rules')).filter(l => !l.startsWith('#') && !l.startsWith('!')) }, { rules: norm(eff.Filtering.Rules) }))));
  }

  if (can('network.manage')) {
    add('router', h('div', { class: 'card' },
      h('h2', {}, 'Names from your router ', origin('local_dns')),
      form({ 'data-track': true }, [
        h('p', { class: 'muted' }, 'DNServ can ask your router what each device is called, and sends lookups for local names (like printer.lan) to it.'),
        h('label', { for: 'localdns' }, 'Your router\u2019s address'),
        h('input', { id: 'localdns', name: 'localdns', type: 'text', value: eff.DNS.LocalDNS || '', placeholder: '192.168.1.1', spellcheck: 'false' }),
        h('p', { class: 'muted small' }, 'Usually the address you type to open your router\u2019s settings. Leave empty to turn this off.'),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save')),
      ], (f) => save({ local_dns: val(f, 'localdns').trim() }, { local_dns: eff.DNS.LocalDNS || '' }))));
    let browserTZ = '';
    try { browserTZ = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (_) { /* old browser */ }
    let zones = [];
    try { zones = Intl.supportedValuesOf('timeZone'); } catch (_) { /* old browser */ }
    const tz = h('input', { id: 'tz', name: 'tz', type: 'text', value: eff.TimeZone || '', placeholder: 'Container time zone (UTC unless TZ is set)', list: 'tzlist', spellcheck: 'false' });
    add('timezone', h('div', { class: 'card' },
      h('h2', {}, 'Time zone ', origin('time_zone')),
      form({ 'data-track': true }, [
        h('p', { class: 'muted' }, 'Group schedules, such as bedtimes, follow this time zone.'),
        h('label', { for: 'tz' }, 'Time zone'), tz,
        h('datalist', { id: 'tzlist' }, zones.map(z => h('option', { value: z }))),
        browserTZ && browserTZ !== eff.TimeZone ? h('p', { class: 'small' }, h('button', { type: 'button', class: 'link', onclick: () => { tz.value = browserTZ; } }, 'Use ' + browserTZ + ' (this browser’s)')) : null,
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save')),
      ], (f) => save({ time_zone: val(f, 'tz').trim() }, { time_zone: eff.TimeZone || '' }))));
    add('networks', h('div', { class: 'card' },
      h('h2', {}, 'Allowed networks ', origin('allowed_nets')),
      form({ 'data-track': true }, [
        h('p', { class: 'muted' }, 'Only devices in these networks may use this DNS server. Leave empty to allow private networks only (the safe default).'),
        h('textarea', { name: 'nets', spellcheck: 'false', 'aria-label': 'Allowed networks', class: 'short', placeholder: 'Private networks (default):\n192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12 and others' }, (eff.DNS.AllowedNets || []).join('\n')),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save')),
      ], (f) => save({ allowed_nets: lines(val(f, 'nets')) }, { allowed_nets: norm(eff.DNS.AllowedNets) }))));
  }

  if (can('lists.manage')) {
    const ac = eff.Analytics;
    let intel = { sources: [] };
    try { intel = await api('GET', '/analytics/intel'); } catch (_) { /* status unknown */ }
    add('risk', h('div', { class: 'card' },
      h('h2', {}, 'Risk scoring ', origin('threat_feeds', 'trusted_domains', 'risk_scoring')),
      h('div', { class: 'row' }, h('button', { type: 'button', onclick: () => scoringGuide() }, 'How risk scores work'),
        h('button', { type: 'button', onclick: () => scoringTune() }, 'Tune scoring')),
      form({ 'data-track': true }, [
        h('p', { class: 'muted' }, 'Analytics marks risky domains using public malware and phishing feeds and how a name looks. It never blocks on its own.'),
        h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'feeds', checked: ac.ThreatFeeds }), 'Download threat feeds (about 30 MB of memory)'),
        h('label', { for: 'trusted' }, 'Trusted domains, never marked risky (one per line, covers subdomains)'),
        h('textarea', { id: 'trusted', name: 'trusted', spellcheck: 'false', class: 'short' }, (ac.TrustedDomains || []).join('\n')),
        intel.sources.length ? h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Source'), h('th', {}, 'Entries'), h('th', {}, 'Updated'), h('th', {}, 'Status'))),
          h('tbody', {}, intel.sources.map(x => h('tr', {}, h('td', {}, x.name), h('td', {}, fmtNum(x.entries)), h('td', {}, x.updated ? ago(x.updated) : '\u2014'),
            h('td', {}, x.needs_key ? h('span', { class: 'badge warn', title: x.error }, 'needs abuse.ch key') : x.error ? h('span', { class: 'badge bad', title: x.error }, x.entries ? 'update failed, using saved copy' : 'download failed') : h('span', { class: 'badge ok' }, 'ok'))))))) : null,
        h('p', { class: 'muted small' }, 'Domain types and owners come from AdGuard\u2019s companies database (CC BY-SA 4.0).'),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save')),
      ], (f) => save({ threat_feeds: f.elements.feeds.checked, trusted_domains: lines(val(f, 'trusted')) }, { threat_feeds: ac.ThreatFeeds, trusted_domains: norm(ac.TrustedDomains) }))));

    // Location data: which country answers point to. Analytics only.
    const geo = intel.geo || {};
    const codes = (s) => [...new Set(s.split(/[\s,;]+/).map(x => x.trim().toUpperCase()).filter(x => /^[A-Z]{2}$/.test(x)))];
    const ccIn = h('input', { id: 'flagcc', name: 'flagcc', type: 'text', spellcheck: 'false', placeholder: 'RU, KP', value: (ac.FlagCountries || []).join(', '), oninput: () => showCC() });
    const ccNames = h('p', { class: 'muted small' });
    const showCC = () => { const c = codes(ccIn.value); fill(ccNames, c.length ? c.map((x, i) => [i ? ', ' : '', flag(x), ' ', countryName(x)]) : 'None. Two-letter country codes, separated by commas.'); };
    showCC();
    const geoState = !ac.GeoData ? null
      : geo.loaded ? h('p', { class: 'small' }, h('span', { class: 'badge ' + (geo.error ? 'warn' : 'ok'), title: geo.error || '' }, geo.error ? 'update failed, using saved copy' : 'ok'), ' ', fmtNum(geo.ranges), ' address ranges · updated ', ago(geo.updated))
      : geo.error ? msg('err', 'Couldn\u2019t download the location data: ' + geo.error + '. It retries daily.')
      : h('p', { class: 'muted small' }, 'Downloading the location data. It takes a minute; reload to check.');
    add('geo', h('div', { class: 'card' },
      h('h2', {}, 'Location data ', origin('geo_data', 'flag_countries')),
      form({ 'data-track': true }, [
        h('p', { class: 'muted' }, 'Shows which country each answer\u2019s address is in: on the Analytics page, in the Query log and domain details, and as a traffic map view. It never blocks anything. To block sites by name ending (.ru, .zip), use ', h('a', { href: '#/services' }, 'Blocked services'), '.'),
        h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'geo', checked: ac.GeoData }), 'Download location data (a few MB, updated monthly; each server downloads its own copy)'),
        geoState,
        h('label', { for: 'flagcc' }, 'Countries to mark as risky'), ccIn, ccNames,
        h('p', { class: 'muted small' }, 'A domain whose answer points to one of these countries gets ', fmtNum((ac.Scoring || {}).country_points || 0), ' risk points (change it in Tune scoring). It applies to new lookups. Big sites answer from servers near you, so expect few matches from them; it mostly catches smaller sites hosted there.'),
        h('p', { class: 'muted small' }, 'IP to Country Lite by ', h('a', { href: 'https://db-ip.com', target: '_blank', rel: 'noopener' }, 'DB-IP'), ', licensed CC BY 4.0. Country-level accuracy is high but not perfect.'),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save')),
      ], (f) => save({ geo_data: f.elements.geo.checked, flag_countries: codes(ccIn.value) }, { geo_data: !!ac.GeoData, flag_countries: ac.FlagCountries || [] }))));
  }

  if (can('lists.manage') && eff.Analytics.ThreatFeeds) {
    const set = async (key) => {
      try { await api('PUT', '/abusech', { key }); toast(key ? 'abuse.ch key saved. URLhaus and ThreatFox download in a moment.' : 'abuse.ch key removed.'); route(); } catch (e) { toast(e.message, 'err'); }
    };
    let ik = false;
    try { ik = (await api('GET', '/analytics/intel')).abusech_key; } catch (_) { /* unknown */ }
    add('abusech', h('div', { class: 'card' },
      h('h2', {}, 'abuse.ch key'),
      form({}, [
        h('p', { class: 'muted' }, 'The URLhaus and ThreatFox malware feeds need a free abuse.ch Auth-Key. Sign in at ', h('a', { href: 'https://auth.abuse.ch/', target: '_blank', rel: 'noopener' }, 'auth.abuse.ch'), ' (a GitHub, Google or Microsoft account works) and copy the Auth-Key from your profile. The free key is for non-commercial use.'),
        ik ? h('p', {}, h('span', { class: 'badge ok' }, 'Key saved'), ' ', h('button', { class: 'link', type: 'button', onclick: () => set('') }, 'Remove key')) : null,
        h('label', { for: 'ackey' }, ik ? 'Replace the key' : 'Auth-Key'),
        h('input', { id: 'ackey', name: 'ackey', type: 'password', autocomplete: 'off', spellcheck: 'false' }),
        h('p', { class: 'muted small' }, 'The key is shared with your other servers and never shown again. It isn\u2019t part of backups.'),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save key')),
      ], (f) => { const k = val(f, 'ackey').trim(); if (k) return set(k); })));
  }

  if (can('lists.manage')) {
    let vt = { configured: false };
    try { vt = await api('GET', '/virustotal'); } catch (_) { /* unknown */ }
    const set = async (key) => {
      try { await api('PUT', '/virustotal', { key }); toast(key ? 'VirusTotal key saved.' : 'VirusTotal key removed.'); route(); } catch (e) { toast(e.message, 'err'); }
    };
    add('virustotal', h('div', { class: 'card' },
      h('h2', {}, 'VirusTotal'),
      form({}, [
        h('p', { class: 'muted' }, 'Optional. With your own free VirusTotal API key, a domain\u2019s details get a \u201cCheck on VirusTotal\u201d button. Only the domain you check is sent, only when you click, at most 4 a minute. Results are kept for a day.'),
        vt.configured ? h('p', {}, h('span', { class: 'badge ok' }, 'Key saved'), ' ', h('button', { class: 'link', type: 'button', onclick: () => set('') }, 'Remove key')) : null,
        h('label', { for: 'vtkey' }, vt.configured ? 'Replace the key' : 'API key'),
        h('input', { id: 'vtkey', name: 'vtkey', type: 'password', autocomplete: 'off', spellcheck: 'false' }),
        h('p', { class: 'muted small' }, 'The key is shared with your other servers and never shown again. It isn\u2019t part of backups.'),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save key')),
      ], (f) => { const k = val(f, 'vtkey').trim(); if (k) return set(k); })));
  }

  if (isAdmin() && want('history')) {
    const hc = eff.History;
    let hs = null;
    try { hs = (await api('GET', '/status')).history; } catch (_) { /* size unknown */ }
    add('history', h('div', { class: 'card' },
      h('h2', {}, 'Query history ', origin('history_days', 'stats_days')),
      form({ 'data-track': true }, [
        h('p', { class: 'muted' }, 'Each server keeps its own history for Analytics and the Query log. Nothing leaves your servers. Set a number to 0 to keep none.'),
        h('label', { for: 'hdays' }, 'Keep every query for (days)'),
        h('input', { id: 'hdays', name: 'hdays', type: 'number', min: 0, max: 365, value: hc.Days }),
        h('p', { class: 'muted small' }, 'Lets you search what each device looked up. Takes about 33 MB per day kept for every 100,000 queries a day; a typical home makes 10,000 to 50,000.'),
        h('label', { for: 'sdays' }, 'Keep hourly totals for (days)'),
        h('input', { id: 'sdays', name: 'sdays', type: 'number', min: 0, max: 730, value: hc.StatsDays }),
        h('p', { class: 'muted small' }, 'Charts and top lists. Much smaller than every query.'),
        hs ? h('p', { class: 'muted small' }, 'This server’s history uses ', fmtSize(hs.bytes), '.', hs.dropped ? ' ' + fmtNum(hs.dropped) + ' queries weren’t saved because the disk couldn’t keep up.' : '') : null,
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save')),
      ], (f) => save({ history_days: Number(val(f, 'hdays')), stats_days: Number(val(f, 'sdays')) }, { history_days: hc.Days, stats_days: hc.StatsDays })),
      h('h3', {}, 'Start over'),
      h('p', { class: 'muted small' }, 'Deletes history on every server. This can’t be undone, and backups don’t include history.'),
      h('div', { class: 'actions' },
        clearHistoryButton('performance', 'Clear performance stats', 'Clear performance stats on every server? Response times, upstream timings and their warnings start again from now. The query history, Analytics and the Query log are kept.'),
        clearHistoryButton('history', 'Delete all query history', 'Delete all query history on every server? Every saved query, the Analytics totals and the performance stats are deleted, and everything starts again from now.'))));
  }

  if (isAdmin() && want('export')) {
    let ex = null;
    try { ex = await api('GET', '/export'); } catch (_) { /* unavailable */ }
    if (ex) add('export', exportCard(ex));
  }

  if (isAdmin() && want('https')) {
    let hs = null;
    try { hs = await api('GET', '/https'); } catch (_) { /* unavailable */ }
    if (hs) add('https', httpsCard(hs));
  }

  if (can('cluster.manage') && want('usage')) {
    const uc = await usageCard();
    if (uc) add('usage', uc);
  }

  // A row of section chips at the top, so a long settings page is one
  // click from any section (buttons, not links, to keep the #/ routes).
  const secs = sections.flat(Infinity).filter(x => x instanceof Element);
  const jump = secs.length > 3 ? h('nav', { class: 'jump', 'aria-label': 'Sections' }, secs.map(sec => {
    const t = sec.querySelector('h2');
    return t ? h('button', { type: 'button', onclick: () => sec.scrollIntoView({ behavior: 'smooth', block: 'start' }) }, t.firstChild ? t.firstChild.textContent : t.textContent) : null;
  })) : null;
  if (!sections.length) sections.push(msg('warn', 'Nothing here you can change. An admin can give you access.'));
  page(main, title, jump, sections);
  // #/upstream?card=cache opens the page at that card.
  const card = hashParams().get('card');
  const el = card && document.getElementById('card-' + card);
  if (el) { el.scrollIntoView({ block: 'start' }); el.classList.add('flash'); }
}

// ---------- dashboard HTTPS ----------

const HTTPS_MODES = [
  ['', 'Off', 'The dashboard uses plain HTTP. Fine on a home network you trust, or behind a reverse proxy that does HTTPS.'],
  ['self_signed', 'Self-signed', 'Each server makes its own certificate. Traffic is encrypted, but browsers warn until you accept the certificate once on each device.'],
  ['upload', 'Upload a certificate', 'Paste a certificate and its private key, for example one from your own certificate authority. You’ll need to paste a new one before it expires.'],
  ['files', 'Certificate files in a folder', 'Read the certificate from a folder mounted into the container, such as Nginx Proxy Manager’s, Traefik’s, Caddy’s or certbot’s. Renewals are picked up within a minute.'],
  ['npm', 'From Nginx Proxy Manager', 'Sign in to Nginx Proxy Manager and pick one of its certificates. DNServ downloads it again twice a day, so renewals arrive on their own.'],
  ['acme', 'Let’s Encrypt (built in)', 'DNServ gets a free trusted certificate from Let’s Encrypt for the names you list, shares it with your other servers, and renews it 30 days before it expires. Your servers don’t need to be reachable from the internet: you prove you own the names with a DNS record.'],
];

const ACME_METHODS = [
  ['dns_api', 'Automatic, through my DNS host', 'DNServ adds and removes the records through your DNS host’s API. Nothing to do at renewal.'],
  ['helper', 'Set once, with a CNAME record', 'Add one CNAME record per name, one time only. It points the check at an acme-dns server, which DNServ updates at each renewal. Works with any DNS host, even ones without an API.'],
  ['manual', 'By hand', 'DNServ shows you a TXT record to add for each name and carries on once it sees them. The values change at every renewal (every 60 days or so), so you’ll do this again each time.'],
];

const stripMd = (t) => String(t || '').replace(/`/g, '').replace(/\[([^\]]+)\]\([^)]+\)/g, '$1').replace(/\s*\(since v[\d.]+\)/g, '');

// acmePanel is the Let's Encrypt part of the HTTPS card.
function acmePanel(s) {
  const a = s.acme || {};
  const saved = new Set(a.saved_settings || []);
  let hosts = null, hostCode = a.dns_host || '';
  const method = h('select', { id: 'hamethod', name: 'acme_method' }, ACME_METHODS.map(([v, label]) => h('option', { value: v, selected: (a.method || 'dns_api') === v }, label)));
  const methodNote = h('p', { class: 'muted small' });
  const fields = h('div');
  const hostInfo = h('div');
  const hostPick = combo({ label: 'DNS host', placeholder: 'Type to search, such as Cloudflare', options: [], value: hostCode, onchange: (v) => { hostCode = v; drawFields(); } });
  hostPick.addEventListener('focusin', loadHosts, { once: true });
  async function loadHosts() {
    if (hosts) return;
    try {
      hosts = (await api('GET', '/https/dns-hosts')).hosts || [];
      hostPick.setOptions(hosts.map(x => ({ value: x.code, label: x.name, detail: x.name.toLowerCase().replace(/\s+/g, '') === x.code ? '' : x.code })));
      drawFields();
    } catch (e) { fill(hostInfo, msg('err', e.message)); }
  }
  const savedHere = (k) => saved.has(k) && a.dns_host === hostCode;
  const cap = (t) => t.charAt(0).toUpperCase() + t.slice(1);
  // One box: a plain label, with lego's setting name small underneath for
  // anyone following its documentation.
  const input = (k, label, secret, hint, note) => h('div', {},
    h('label', { for: 'hds-' + k }, label),
    h('input', { id: 'hds-' + k, 'data-setting': k, type: secret ? 'password' : 'text', spellcheck: 'false', autocomplete: 'new-password',
      placeholder: savedHere(k) ? 'saved' : (hint || '') }),
    h('p', { class: 'muted small' }, note ? [note, ' · '] : null, h('code', {}, k)));
  const generic = ([k, d], secret) => {
    const text = stripMd(d).replace(/^Managed by the AWS client\.?\s*/i, '');
    return input(k, cap(text.split(/[.(]/)[0].replace(/^the\s+/i, '').trim() || k), secret, '', text.includes('(') || text.includes('.') ? text : null);
  };
  function drawFields() {
    const x = hosts && hosts.find(o => o.code === hostCode);
    if (!x) { fill(fields); fill(hostInfo, hostCode && !hosts ? null : h('p', { class: 'muted small' }, 'About 190 DNS hosts are supported.')); return; }
    const creds = x.credentials.filter(([, d]) => !/^alias to/i.test(d));
    const guide = h('a', { href: 'https://go-acme.github.io/lego/dns/' + x.code + '/', target: '_blank', rel: 'noopener' }, 'Full details for ' + x.name);
    const more = x.additional.length ? h('details', {}, h('summary', {}, 'More settings'), x.additional.map(c => generic(c, false))) : null;
    if (x.main && x.main.length) {
      const mainVars = new Set(x.main.map(f => f.var));
      const others = creds.filter(([k]) => !mainVars.has(k));
      const usingOther = others.some(([k]) => savedHere(k));
      fill(hostInfo, h('p', { class: 'muted small' }, x.help, ' ', guide, '.'));
      fill(fields, x.main.map(f => input(f.var, f.label + (f.optional ? ' (optional)' : ''), f.secret, f.hint)),
        h('p', { class: 'muted small' }, 'Saved values aren’t shown again; leave a box empty to keep it.'),
        others.length ? h('details', { open: usingOther }, h('summary', {}, 'Other ways to sign in'),
          h('p', { class: 'muted small' }, 'Only if you can’t use the above. Fill in one way, not all of these.'),
          others.map(c => generic(c, true))) : null,
        more);
      return;
    }
    fill(hostInfo, h('p', { class: 'muted small' }, 'Fill in what your ', x.name, ' login needs. Some hosts list alternatives, so you won’t need every box. Leave a saved value empty to keep it. ', guide, '.'));
    fill(fields, creds.map(c => generic(c, true)), more);
  }
  if (hostCode) loadHosts();
  const records = (a.records || []);
  const recordTable = records.length ? h('div', { class: 'scroll' }, h('table', {},
    h('thead', {}, h('tr', {}, h('th', {}, 'Name'), h('th', {}, 'Type'), h('th', {}, 'Value'))),
    h('tbody', {}, records.map(r => h('tr', {}, h('td', { class: 'mono small' }, r.name), h('td', {}, r.type), h('td', { class: 'mono small' }, r.value)))))) : null;
  const helperBox = h('div', {},
    h('label', { for: 'hahelper' }, 'acme-dns server'),
    h('input', { id: 'hahelper', name: 'acme_helper', type: 'text', spellcheck: 'false', value: a.helper || '', placeholder: 'https://auth.acme-dns.io' }),
    h('p', { class: 'muted small' }, 'Leave empty for the public one, or run your own (github.com/joohoi/acme-dns). Save, then add the CNAME records shown below at your DNS host.'),
    a.method === 'helper' && records.length ? [msg('ok', 'Add these CNAME records at your DNS host, once. DNServ asks for the certificate as soon as they work.'), recordTable] : null);
  const manualBox = h('div', {},
    a.method === 'manual' && records.length ? [msg('warn', 'Add these TXT records at your DNS host now. DNServ checks every minute and carries on once it sees them.'), recordTable]
      : a.method === 'manual' ? h('p', { class: 'muted small' }, 'After you save, the records to add appear here within a minute or two. Refresh this page to see them.') : null);
  const apiBox = h('div', {}, h('label', {}, 'DNS host (where your domain’s DNS records are kept)'), hostPick, hostInfo, fields);
  const showMethod = () => {
    const m = method.value;
    methodNote.textContent = (ACME_METHODS.find(x => x[0] === m) || [])[2] || '';
    apiBox.hidden = m !== 'dns_api'; helperBox.hidden = m !== 'helper'; manualBox.hidden = m !== 'manual';
  };
  method.addEventListener('change', showMethod);
  showMethod();
  const panel = h('div', {},
    h('label', { for: 'hanames' }, 'Names for the certificate (one per line)'),
    h('textarea', { id: 'hanames', name: 'acme_names', class: 'short', spellcheck: 'false', placeholder: 'dns1.example.com\ndns2.example.com' }, (a.names || []).join('\n')),
    h('p', { class: 'muted small' }, 'Names in a domain you own, one for each server. They only need to work on your network: point each at its server in Local names. One certificate lists them all and every server uses it, so no wildcard is needed.'),
    h('label', { for: 'haemail' }, 'Email (optional)'),
    h('input', { id: 'haemail', name: 'acme_email', type: 'text', inputmode: 'email', autocomplete: 'email', value: a.email || '', placeholder: 'you@example.com' }),
    h('p', { class: 'muted small' }, 'Let’s Encrypt may use it to tell you about problems with your account.'),
    h('label', { for: 'hamethod' }, 'How to prove you own the names'), method, methodNote,
    apiBox, helperBox, manualBox,
    h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'acme_staging', checked: !!a.staging }),
      h('span', {}, 'Test run: use Let’s Encrypt’s staging service (browsers won’t trust the certificate)')));
  panel.body = () => {
    const settings = {};
    fields.querySelectorAll('[data-setting]').forEach(i => { if (i.value.trim()) settings[i.dataset.setting] = i.value; });
    const f = panel.closest('form');
    return { method: method.value, names: lines(val(f, 'acme_names')), email: val(f, 'acme_email').trim(), staging: f.elements.acme_staging.checked,
      helper: val(f, 'acme_helper').trim(), dns_host: hostPick.value, dns_settings: settings };
  };
  return panel;
}

function httpsCard(hs) {
  const s = hs.settings, servers = hs.servers || [];
  const panels = {}, box = h('div');
  const mode = h('select', { id: 'hmode', name: 'mode' }, HTTPS_MODES.map(([v, label]) => h('option', { value: v, selected: s.mode === v }, label)));
  const note = h('p', { class: 'muted small' });
  const show = () => {
    const m = mode.value;
    note.textContent = (HTTPS_MODES.find(x => x[0] === m) || [])[2] || '';
    for (const [k, el] of Object.entries(panels)) el.hidden = k !== m;
    redirect.hidden = m === '';
  };
  mode.addEventListener('change', show);

  panels.self_signed = h('div', {},
    h('label', { for: 'hnames' }, 'Extra names for the certificate (one per line, optional)'),
    h('textarea', { id: 'hnames', name: 'names', class: 'short', spellcheck: 'false', placeholder: 'dns1.example.com' }, (s.names || []).join('\n')),
    h('p', { class: 'muted small' }, 'Each server already includes its own name and addresses, and the name you opened this page with.'));
  panels.upload = h('div', {},
    s.mode === 'upload' && s.has_cert ? h('p', { class: 'muted small' }, 'A certificate is saved. Leave these empty to keep it.') : null,
    h('label', { for: 'hcert' }, 'Certificate (PEM, with any intermediate certificates after it)'),
    h('textarea', { id: 'hcert', name: 'cert', class: 'short mono', spellcheck: 'false', placeholder: '-----BEGIN CERTIFICATE-----' }),
    h('label', { for: 'hkey' }, 'Private key (PEM)'),
    h('textarea', { id: 'hkey', name: 'key', class: 'short mono', spellcheck: 'false', placeholder: '-----BEGIN PRIVATE KEY-----' }));
  panels.files = h('div', {},
    h('label', { for: 'hcf' }, 'Certificate file, as the container sees it'),
    h('input', { id: 'hcf', name: 'cert_file', type: 'text', spellcheck: 'false', value: s.cert_file || '', placeholder: '/certs/live/npm-3/fullchain.pem' }),
    h('label', { for: 'hkf' }, 'Key file'),
    h('input', { id: 'hkf', name: 'key_file', type: 'text', spellcheck: 'false', value: s.key_file || '', placeholder: '/certs/live/npm-3/privkey.pem' }),
    h('p', { class: 'muted small' }, 'Mount the folder read-only in docker-compose.yml, for example ', h('code', {}, '- /path/to/npm/letsencrypt:/certs:ro'),
      '. For Nginx Proxy Manager, mount its whole letsencrypt folder: the files in live/ point into archive/. Servers that can’t see the folder use the copy shared by the others.'));

  const npm = s.npm || {};
  const certSel = h('select', { id: 'hnpmcert', name: 'npm_cert' },
    npm.cert_id ? h('option', { value: npm.cert_id, selected: true }, npm.cert_name || ('Certificate ' + npm.cert_id)) : h('option', { value: '' }, 'Sign in to list certificates'));
  const npmMsg = h('div');
  const listBtn = h('button', { type: 'button', class: 'small', onclick: async () => {
    const f = listBtn.form;
    listBtn.disabled = true;
    fill(npmMsg);
    try {
      const r = await api('POST', '/https/npm/certificates', { url: val(f, 'npm_url'), email: val(f, 'npm_email'), password: val(f, 'npm_password') });
      const list = r.certificates || [];
      fill(certSel, list.length ? list.map(c => h('option', { value: c.id, selected: c.id === npm.cert_id },
        c.name + (c.domains && c.domains.length > 1 ? ' (+' + (c.domains.length - 1) + ' more)' : '') + (c.expires && !c.expires.startsWith('0001') ? ', expires ' + new Date(c.expires).toLocaleDateString() : '')))
        : h('option', { value: '' }, 'Nginx Proxy Manager has no certificates'));
      fill(npmMsg, msg('ok', 'Found ' + list.length + ' certificate' + (list.length === 1 ? '' : 's') + '. Pick the one for this server’s name.'));
    } catch (e) { fill(npmMsg, msg('err', e.message)); }
    listBtn.disabled = false;
  } }, 'Sign in and list certificates');
  panels.npm = h('div', {},
    h('label', { for: 'hnpmurl' }, 'Nginx Proxy Manager admin address'),
    h('input', { id: 'hnpmurl', name: 'npm_url', type: 'text', spellcheck: 'false', autocomplete: 'off', value: npm.url || '', placeholder: 'http://192.168.1.10:81' }),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', { for: 'hnpmemail' }, 'Email'), h('input', { id: 'hnpmemail', name: 'npm_email', type: 'text', autocomplete: 'off', value: npm.email || '' })),
      h('div', { class: 'grow' }, h('label', { for: 'hnpmpw' }, 'Password'), h('input', { id: 'hnpmpw', name: 'npm_password', type: 'password', autocomplete: 'new-password', placeholder: npm.has_password ? 'saved' : '' }))),
    h('p', { class: 'muted small' }, 'Best: in Nginx Proxy Manager, add a user just for DNServ with Certificates set to View and Visibility set to All items. The password is shared with your other servers so they can renew, never shown again, and not in backups. Needs Nginx Proxy Manager 2.10 or later.'),
    h('div', { class: 'actions left' }, listBtn), npmMsg,
    h('label', { for: 'hnpmcert' }, 'Certificate'), certSel,
    h('p', { class: 'muted small' }, 'Pick a certificate for the name you’ll open the dashboard with, such as dns1.example.com, and point that name at this server in Local names. A wildcard certificate (*.example.com) covers every server.'));
  panels.acme = acmePanel(s);

  const redirect = h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'redirect', checked: s.redirect }),
    h('span', {}, 'Send browsers that open http:// to https://'));

  const status = servers.length ? h('div', { class: 'scroll' }, h('table', {},
    h('thead', {}, h('tr', {}, h('th', {}, 'Server'), h('th', {}, 'HTTPS'), h('th', {}, 'Certificate'), h('th', {}, 'Expires'))),
    h('tbody', {}, servers.map(n => h('tr', {},
      h('td', {}, n.server),
      h('td', {}, n.unreachable ? h('span', { class: 'badge warn', title: n.unreachable }, 'unreachable')
        : n.forced ? h('span', { class: 'badge warn', title: 'DNSERV_HTTPS=off is set on this server' }, 'forced off')
        : n.on ? h('span', { class: 'badge ' + (n.error ? 'warn' : 'ok'), title: n.error || '' }, n.error ? 'on, with a problem' : 'on') : h('span', { class: 'badge' }, 'off'),
        n.requesting ? h('span', { class: 'badge', title: 'This server is asking Let’s Encrypt for the certificate' }, 'requesting…') : null),
      h('td', { class: 'small' }, n.cert ? [n.cert.self_signed ? 'self-signed' : (n.cert.issuer || ''), ' · ', (n.cert.names || []).slice(0, 3).join(', ')] : '—'),
      h('td', { class: 'small' }, n.cert ? new Date(n.cert.not_after).toLocaleDateString() : '—'))))))
    : null;
  const problems = servers.filter(n => n.error && n.error !== s.fetch_error).map(n => msg('warn', n.server + ': ' + n.error + (n.cert && n.cert.self_signed && s.mode !== 'self_signed' ? ' Using a self-signed certificate until this is fixed.' : '')));

  const card = h('div', { class: 'card' },
    h('h2', {}, 'Dashboard HTTPS'),
    h('p', { class: 'muted' }, 'Encrypts the dashboard and its sign-in on your network. Plain HTTP keeps working unless you turn on the redirect.'),
    s.mode ? h('p', { class: 'muted small' }, 'Open ', h('code', {}, 'https://<name>/'), ' (port 443) or ', h('code', {}, 'https://<name>:8080'), '. Port 443 only answers if the container publishes it: the current docker-compose.yml does (', h('code', {}, '443:443'), '). If it won’t connect, add that line, or if something else on the server uses 443, set ', h('code', {}, 'DNSERV_HTTPS_PORT=8443'), ' in .env and use that port.') : null,
    form({ 'data-track': true }, [
      h('label', { for: 'hmode' }, 'Certificate'), mode, note,
      Object.values(panels), redirect,
      h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save')),
    ], async (f) => {
      const m = mode.value, body = { mode: m, redirect: f.elements.redirect.checked };
      if (m === 'self_signed') body.names = lines(val(f, 'names'));
      if (m === 'upload') { body.cert_pem = val(f, 'cert'); body.key_pem = val(f, 'key'); }
      if (m === 'files') { body.cert_file = val(f, 'cert_file').trim(); body.key_file = val(f, 'key_file').trim(); }
      if (m === 'acme') body.acme = panels.acme.body();
      if (m === 'npm') body.npm = { url: val(f, 'npm_url').trim(), email: val(f, 'npm_email').trim(), password: val(f, 'npm_password'), cert_id: Number(certSel.value) || 0 };
      const r = await api('PUT', '/https', body);
      fill(box, httpsCard(r));
      // Other servers take a moment to switch; show where they got to.
      setTimeout(async () => { try { fill(box, httpsCard(await api('GET', '/https'))); } catch (_) { /* keep */ } }, 2500);
      return null;
    }),
    s.fetch_error ? msg('warn', 'Last renewal check failed: ' + s.fetch_error) : null,
    problems,
    status,
    h('p', { class: 'muted small' }, 'Locked out by a bad certificate? Plain http:// still works unless the redirect is on. Otherwise start the container with ', h('code', {}, 'DNSERV_HTTPS=off'), '.'));
  show();
  fill(box, card);
  return box;
}

// ---------- import from AdGuard Home or Pi-hole ----------

async function importPage(main) {
  const result = h('div');
  const formBox = h('div');
  const sources = {
    adguard: { label: 'AdGuard Home', form: adguardForm },
    pihole: { label: 'Pi-hole', form: piholeForm },
  };
  let cur = store.get('import-source') || 'adguard';
  if (!sources[cur]) cur = 'adguard';
  const tabs = h('div', { class: 'seg', role: 'group', 'aria-label': 'Import from' });
  const draw = () => {
    tabs.replaceChildren(...Object.entries(sources).map(([k, v]) => h('button', { type: 'button', class: k === cur ? 'on' : '', 'aria-pressed': String(k === cur),
      onclick: () => { cur = k; store.set('import-source', k); fill(result); draw(); } }, v.label)));
    fill(formBox, sources[cur].form(result));
  };
  draw();
  page(main, 'Import settings', h('div', { class: 'import' }, h('div', { class: 'card' }, h('label', {}, 'Import from'), tabs, formBox), result));
}

function adguardForm(result) {
  return form({}, [
    h('p', { class: 'muted' }, 'DNServ reads your blocklists, custom rules, DNS rewrites, devices and upstream servers from AdGuard Home, shows you what it found, and adds what you choose. Nothing changes in AdGuard Home, and the password is used once and not saved.'),
    h('label', { for: 'agurl' }, 'AdGuard Home address'),
    h('input', { id: 'agurl', name: 'url', type: 'text', placeholder: 'http://192.168.1.2:3000', autofocus: true, autocomplete: 'off', spellcheck: 'false', required: true }),
    h('p', { class: 'muted small' }, 'The address you open AdGuard Home’s dashboard at.'),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', { for: 'aguser' }, 'Username'), h('input', { id: 'aguser', name: 'username', type: 'text', autocomplete: 'off' })),
      h('div', { class: 'grow' }, h('label', { for: 'agpass' }, 'Password'), h('input', { id: 'agpass', name: 'password', type: 'password', autocomplete: 'off' }))),
    h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'insecure' }), h('span', {}, 'Accept a self-signed certificate (only for https:// addresses)')),
    h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Read settings')),
  ], async (f) => {
    fill(result, h('div', { class: 'card' }, h('div', { class: 'spinner' }), h('p', { class: 'muted small tc' }, 'Reading AdGuard Home…')));
    let res;
    try {
      res = await api('POST', '/import/adguard/preview', { url: val(f, 'url'), username: val(f, 'username'), password: val(f, 'password'), insecure: f.elements.insecure.checked });
    } catch (e) { fill(result); throw e; }
    f.elements.password.value = '';
    importPreview(result, res.id, res.plan, 'adguard');
  });
}

function piholeForm(result) {
  const box = h('div');
  let how = store.get('pihole-how') || 'file';
  const seg = h('div', { class: 'seg', role: 'group', 'aria-label': 'How to read Pi-hole' });
  const draw = () => {
    seg.replaceChildren(...[['file', 'Upload a Teleporter file'], ['api', 'Connect to Pi-hole']].map(([k, label]) =>
      h('button', { type: 'button', 'aria-pressed': String(k === how), onclick: () => { how = k; store.set('pihole-how', k); fill(result); draw(); } }, label)));
    fill(box, how === 'file' ? teleporterForm(result) : piholeAPIForm(result));
  };
  draw();
  return h('div', {}, h('p', { class: 'muted' }, 'DNServ reads your adlists, allowed and blocked domains, groups, clients, local DNS records and upstream servers, shows you what it found, and adds what you choose. Nothing changes in Pi-hole.'),
    seg, box);
}

function teleporterForm(result) {
  return form({}, [
    h('p', { class: 'muted small mt-s' }, 'In Pi-hole, open Settings → Teleporter and press Export (Pi-hole 6), or Backup (Pi-hole 5). Then choose the file it downloads. Works even if Pi-hole is already switched off. The file is read once and not kept.'),
    h('label', { for: 'phfile' }, 'Teleporter file'),
    h('input', { id: 'phfile', name: 'file', type: 'file', accept: '.zip,.gz,.tgz,application/zip,application/gzip', required: true }),
    h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Read file')),
  ], async (f) => {
    fill(result, h('div', { class: 'card' }, h('div', { class: 'spinner' }), h('p', { class: 'muted small tc' }, 'Reading the Teleporter file…')));
    const fd = new FormData();
    fd.append('file', f.elements.file.files[0]);
    let res;
    try { res = await apiForm('/import/pihole/teleporter', fd); } catch (e) { fill(result); throw e; }
    importPreview(result, res.id, res.plan, 'pihole');
  });
}

function piholeAPIForm(result) {
  return form({}, [
    h('p', { class: 'muted small mt-s' }, 'For Pi-hole 6 while it’s running. DNServ only reads, then signs out, and the password is used once and not saved.'),
    h('label', { for: 'phurl' }, 'Pi-hole address'),
    h('input', { id: 'phurl', name: 'url', type: 'text', placeholder: 'http://192.168.1.2', autocomplete: 'off', spellcheck: 'false', required: true }),
    h('p', { class: 'muted small' }, 'The address you open Pi-hole’s dashboard at (with or without /admin).'),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', { for: 'phpass' }, 'Password'), h('input', { id: 'phpass', name: 'password', type: 'password', autocomplete: 'off' })),
      h('div', { class: 'grow' }, h('label', { for: 'phtotp' }, 'Two-factor code (if turned on)'), h('input', { id: 'phtotp', name: 'totp', type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 7 }))),
    h('p', { class: 'muted small' }, 'Pi-hole’s web password, or an app password (Pi-hole: Settings → Web interface / API), which needs no code.'),
    h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'insecure' }), h('span', {}, 'Accept a self-signed certificate (Pi-hole makes one for https:// addresses)')),
    h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Read settings')),
  ], async (f) => {
    fill(result, h('div', { class: 'card' }, h('div', { class: 'spinner' }), h('p', { class: 'muted small tc' }, 'Reading Pi-hole…')));
    let res;
    try {
      res = await api('POST', '/import/pihole/preview', { url: val(f, 'url'), password: val(f, 'password'), totp: val(f, 'totp'), insecure: f.elements.insecure.checked });
    } catch (e) { fill(result); throw e; }
    f.elements.password.value = '';
    f.elements.totp.value = '';
    importPreview(result, res.id, res.plan, 'pihole');
  });
}

function importPreview(box, id, plan, source) {
  const product = plan.product || 'AdGuard Home';
  const pick = [];
  const exclude = new Set();
  const list = (items, title, open, withBoxes) => {
    if (!items || !items.length) return null;
    const shown = items.slice(0, 500);
    return h('details', { open: open || null }, h('summary', {}, title),
      h('ul', { class: 'plain small' }, shown.map(it => h('li', {},
        withBoxes && it.id ? h('label', { class: 'inline' },
          h('input', { type: 'checkbox', checked: true, onchange: (ev) => { if (ev.target.checked) exclude.delete(it.id); else exclude.add(it.id); } }),
          h('span', {}, h('span', { class: 'mono' }, it.text), it.detail ? h('span', { class: 'muted' }, ' · ' + it.detail) : null))
          : h('span', {}, h('span', { class: 'mono' }, it.text), it.detail ? h('span', { class: 'muted' }, ' — ' + it.detail) : null))),
        items.length > shown.length ? h('li', { class: 'muted' }, 'and ' + fmtNum(items.length - shown.length) + ' more') : null));
  };
  const cards = plan.sections.map(s => {
    if (s.info) {
      return h('div', { class: 'card' }, h('h2', {}, s.title),
        h('ul', { class: 'plain small' }, (s.skipped || []).map(it => h('li', {}, h('b', {}, it.text), h('span', { class: 'muted' }, ' — ' + it.detail)))));
    }
    const n = s.items.length, have = (s.have || []).length, skipped = (s.skipped || []).length;
    const counts = [n ? fmtNum(n) + ' to add' : 'Nothing new', have ? fmtNum(have) + ' already in DNServ' : null, skipped ? fmtNum(skipped) + ' can’t move' : null].filter(Boolean).join(' · ');
    let tick = null;
    if (n) {
      tick = h('input', { type: 'checkbox', checked: s.default });
      pick.push({ key: s.key, box: tick });
    }
    return h('div', { class: 'card' },
      n ? h('label', { class: 'inline m0' }, tick, h('h2', { class: 'm0' }, s.title)) : h('h2', { class: 'm0' }, s.title),
      h('p', { class: 'muted small mt-s' }, counts),
      s.note ? h('p', { class: 'small' + (s.default || !n ? '' : ' warn-text') }, s.note) : null,
      list(s.items, 'What will be added', n <= 12, true),
      list(s.have, 'Already in DNServ', false, false),
      list(s.skipped, 'Can’t be moved, and why', skipped <= 6, false));
  });
  const done = h('div');
  const go = h('button', { class: 'primary', type: 'button', onclick: async () => {
    const sections = pick.filter(p => p.box.checked).map(p => p.key);
    if (!sections.length) { fill(done, msg('err', 'Tick at least one section to import.')); return; }
    go.disabled = true;
    try {
      const r = await api('POST', '/import/' + source + '/apply', { id, sections, exclude: [...exclude] });
      const undone = h('div');
      const undo = r.undo ? h('button', { type: 'button', onclick: async () => {
        undo.disabled = true;
        try {
          await api('POST', '/config/versions/' + r.undo + '/restore', {});
          fill(undone, msg('ok', 'Undone: settings, devices and groups are back to how they were before the import.'));
          undo.remove();
        } catch (e) { fill(undone, msg('err', e.message)); undo.disabled = false; }
      } }, 'Undo this import') : null;
      fill(box, h('div', { class: 'card highlight' },
        h('h2', {}, 'Imported from ' + product),
        h('p', {}, r.summary ? 'Added ' + r.summary + '.' : 'Everything was already in DNServ.'),
        r.lists ? h('p', { class: 'muted small' }, 'New lists download in the background and start blocking within a minute.') : null,
        h('p', {}, 'Next: check ', h('a', { href: '#/blocklists' }, 'Blocklists'), ', ', h('a', { href: '#/names' }, 'Local names'), ' and ', h('a', { href: '#/devices' }, 'Devices'),
          ', then point your router’s DNS at DNServ. Keep ' + product + ' running until devices have moved across.'),
        undo ? h('div', { class: 'actions' }, undo) : null, undone));
    } catch (e) {
      fill(done, msg('err', e.message));
      go.disabled = false;
    }
  } }, 'Import selected');
  fill(box,
    h('p', { class: 'muted' }, 'Found ' + product + ' ', plan.version || '', ' at ', h('code', {}, plan.source), '. Tick what to bring across; open a section to leave single items out.'),
    cards,
    pick.length ? h('div', { class: 'card' }, h('div', { class: 'actions m0' }, go, h('button', { type: 'button', onclick: () => fill(box) }, 'Cancel')), done)
      : h('div', { class: 'card' }, h('p', {}, 'Everything DNServ can import is already here.')));
  box.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// ---------- users ----------

function permPicker(role, selected) {
  const box = h('div', { class: 'perms' });
  const draw = (r) => {
    const allowed = r === 'admin' ? Object.keys(PERMS) : r === 'power' ? POWER_PERMS : VIEWER_PERMS;
    box.replaceChildren(...allowed.map(p => h('label', { class: 'inline' },
      h('input', { type: 'checkbox', name: 'perm', value: p, checked: r === 'admin' || p === 'dashboard.view' || selected.includes(p), disabled: r === 'admin' || p === 'dashboard.view' }), PERMS[p])));
  };
  draw(role);
  box.redraw = draw;
  box.read = () => [...box.querySelectorAll('input[name=perm]:checked:not(:disabled)')].map(i => i.value);
  return box;
}

function roleSelect(current, picker) {
  return h('select', { name: 'role', onchange: (ev) => picker.redraw(ev.target.value) },
    h('option', { value: 'viewer', selected: current === 'viewer' }, 'Viewer: sees the dashboard'),
    h('option', { value: 'power', selected: current === 'power' }, 'Power user: changes what you allow'),
    h('option', { value: 'admin', selected: current === 'admin' }, 'Admin: everything, including users'));
}

// dialog opens a modal. Its title row stays at the top while a long
// dialog scrolls, with an X to close it from there.
function dialog(title, kids) {
  const x = h('button', { type: 'button', class: 'dlg-x', 'aria-label': 'Close', title: 'Close', onclick: () => d.close() }, '\u00d7');
  const d = h('dialog', {}, h('div', { class: 'dlg-head' }, h('h2', {}, title), x), kids);
  d.addEventListener('close', () => d.remove());
  document.body.append(d);
  d.showModal();
  // Start where it did before the X existed: on the first field or button.
  if (document.activeElement === x) {
    const first = [...d.querySelectorAll('input, select, textarea, button, a[href]')].find(e => e !== x && !e.disabled && e.offsetParent !== null);
    if (first) first.focus({ preventScroll: true });
  }
  return d;
}

// ask replaces the browser's confirm box: it resolves true if the person agrees.
function ask(question, okLabel, danger) {
  return new Promise((resolve) => {
    let answer = false;
    const ok = h('button', { class: danger === false ? 'primary' : 'primary danger-fill', type: 'button', onclick: () => { answer = true; d.close(); } }, okLabel || 'OK');
    const d = dialog(question, h('div', { class: 'actions' }, ok, h('button', { type: 'button', autofocus: true, onclick: () => d.close() }, 'Cancel')));
    d.addEventListener('close', () => resolve(answer));
  });
}

// toast shows a short message at the bottom of the page.
function toast(text, kind) {
  let box = document.getElementById('toasts');
  if (!box) { box = h('div', { id: 'toasts', 'aria-live': 'polite' }); document.body.append(box); }
  const t = msg(kind || 'ok', text);
  box.append(t);
  setTimeout(() => t.remove(), kind === 'err' ? 8000 : 4000);
}

// editToken renames a token or changes what it can do. Scripts using it
// keep working with the same secret.
function editToken(t, perms) {
  const have = new Set(t.perms || []);
  const d = dialog('Edit token', form({}, [
    h('label', { for: 'tok-name' }, 'Name'),
    h('input', { id: 'tok-name', name: 'name', type: 'text', maxlength: 60, value: t.name, required: true, autofocus: true }),
    h('p', { class: 'muted small' }, 'Can'),
    h('div', { class: 'perms' }, perms.map(p => h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'perm', value: p, checked: have.has(p) }), PERMS[p]))),
    h('p', { class: 'muted small' }, 'Anything using this token keeps working with the new permissions straight away.'),
    h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save'), h('button', { type: 'button', onclick: () => d.close() }, 'Cancel')),
  ], async (f) => {
    const chosen = [...f.querySelectorAll('input[name=perm]:checked')].map(i => i.value);
    if (!chosen.length) throw new Error('Choose at least one permission.');
    await api('PATCH', '/tokens/' + t.id, { name: val(f, 'name').trim(), perms: chosen });
    d.close(); route();
  }));
}

async function users(main) {
  page(main, 'Users', h('p', { class: 'muted' }, 'Loading…'));
  let list;
  try { list = await api('GET', '/users'); } catch (e) { return page(main, 'Users', msg('err', e.message)); }

  const act = async (fn) => { try { const note = await fn(); if (note) toast(note); route(); } catch (e) { toast(e.message, 'err'); } };
  const rows = list.map(u => h('tr', {},
    h('td', {}, h('b', {}, u.username), u.id === ME.user.id ? ' (you)' : '', u.disabled ? ' ' : null, u.disabled ? h('span', { class: 'badge bad' }, 'disabled') : null),
    h('td', {}, u.role, u.sso ? ' ' : null, u.sso ? h('span', { class: 'badge', title: 'Signs in with single sign-on' }, 'SSO') : null),
    h('td', {}, u.mfa_enrolled ? h('span', { class: 'badge ok' }, 'on · ' + u.recovery_codes_left + ' recovery codes') : h('span', { class: 'badge' }, 'set up at next sign-in')),
    h('td', {}, fmtTime(u.created_at)),
    h('td', {}, h('div', { class: 'row' },
      h('button', { class: 'link', onclick: () => editUser(u) }, 'Edit'),
      h('button', { class: 'link', onclick: () => act(() => api('PATCH', '/users/' + u.id, { disabled: !u.disabled })) }, u.disabled ? 'Enable' : 'Disable'),
      h('button', { class: 'link', onclick: () => tempPassword(u) }, 'Set password'),
      u.sso ? h('button', { class: 'link', onclick: async () => (await ask('Unlink ' + u.username + ' from single sign-on? Their next sign-in with the provider links them again if the email still matches.', 'Unlink')) && act(() => api('DELETE', '/users/' + u.id + '/sso')) }, 'Unlink SSO') : null,
      u.mfa_enrolled ? h('button', { class: 'link', onclick: async () => (await ask('Reset two-factor sign-in for ' + u.username + '? Their passkeys are removed and they set up the app again at their next sign-in.', 'Reset 2FA')) && act(() => api('POST', '/users/' + u.id + '/reset-mfa')) }, 'Reset 2FA') : null,
      u.id !== ME.user.id ? h('button', { class: 'link', onclick: async () => (await ask('Sign ' + u.username + ' out on every server? Their API tokens keep working; revoke those under Your account > API tokens.', 'Sign out')) && act(() => api('POST', '/users/' + u.id + '/sign-out')) }, 'Sign out') : null,
      u.id !== ME.user.id ? h('button', { class: 'link danger', onclick: async () => (await ask('Delete ' + u.username + '? Their API tokens stop working.', 'Delete user')) && act(() => api('DELETE', '/users/' + u.id)) }, 'Delete') : null))));

  const picker = permPicker('viewer', []);
  page(main, 'Users',
    h('div', { class: 'card scroll' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'User'), h('th', {}, 'Role'), h('th', {}, 'Two-factor'), h('th', {}, 'Created'), h('th', {}))),
      h('tbody', {}, rows))),
    h('div', { class: 'card' }, h('h2', {}, 'Add a user'),
      form({}, [
        h('div', { class: 'row' },
          h('input', { name: 'username', type: 'text', placeholder: 'Username', required: true, autocomplete: 'off', 'aria-label': 'Username' }),
          h('input', { name: 'password', type: 'text', placeholder: 'Temporary password (12+ characters)', required: true, autocomplete: 'off', spellcheck: 'false', minlength: 12, 'aria-label': 'Temporary password', value: tempPass() }),
          h('button', { type: 'button', onclick: (ev) => { ev.target.closest('form').elements.password.value = tempPass(); } }, 'New password')),
        h('label', {}, 'Role'), roleSelect('viewer', picker),
        h('label', {}, 'Permissions'), picker,
        h('p', { class: 'muted small' }, 'They sign in with this password and must set up an authenticator app before doing anything else.'),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Add user')),
      ], async (f) => {
        const name = val(f, 'username').trim(), pass = val(f, 'password');
        await api('POST', '/users', { username: name, password: pass, role: val(f, 'role'), perms: picker.read() });
        const d = dialog('Added ' + name, [inviteBox(name + ' can sign in now.', name, pass),
          h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'button', onclick: () => d.close() }, 'Done'))]);
        d.addEventListener('close', () => route());
      })),
    await ssoCard());

  function editUser(u) {
    const p = permPicker(u.role, u.perms || []);
    const d = dialog('Edit ' + u.username, form({}, [
      h('label', {}, 'Role'), roleSelect(u.role, p),
      h('label', {}, 'Permissions'), p,
      h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save'), h('button', { type: 'button', onclick: () => d.close() }, 'Cancel')),
    ], async (f) => {
      await api('PATCH', '/users/' + u.id, { role: val(f, 'role'), perms: p.read() });
      d.close();
      route();
    }));
  }

  function tempPassword(u) {
    const d = dialog('Set a password for ' + u.username, form({}, [
      h('p', { class: 'muted' }, 'This signs them out everywhere. Their two-factor setup is kept.'),
      h('div', { class: 'row' },
        h('input', { name: 'password', type: 'text', autocomplete: 'off', spellcheck: 'false', minlength: 12, required: true, autofocus: true, 'aria-label': 'New password', value: tempPass() }),
        h('button', { type: 'button', onclick: (ev) => { ev.target.closest('form').elements.password.value = tempPass(); } }, 'New password')),
      h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Set password'), h('button', { type: 'button', onclick: () => d.close() }, 'Cancel')),
    ], async (f) => {
      const pass = val(f, 'password');
      await api('POST', '/users/' + u.id + '/password', { password: pass });
      d.close();
      const d2 = dialog('New password for ' + u.username, [inviteBox('Password set.', u.username, pass),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'button', onclick: () => d2.close() }, 'Done'))]);
    }));
  }
}

// ssoCard sets up sign-in with an OpenID Connect provider.
async function ssoCard() {
  let c;
  try { c = await api('GET', '/sso'); } catch (e) { return h('div', { class: 'card' }, h('h2', {}, 'Single sign-on'), msg('err', e.message)); }
  const callback = location.origin + '/api/v1/auth/sso/callback';
  const out = h('div');
  const domains = h('input', { id: 'ssodom', name: 'ssodom', type: 'text', value: (c.domains || []).join(', '), placeholder: 'example.com', spellcheck: 'false' });
  const autoBox = h('input', { type: 'checkbox', id: 'ssoauto', name: 'ssoauto', checked: c.auto_create });
  const read = (f) => {
    const body = { name: val(f, 'ssoname').trim(), issuer: val(f, 'ssoiss').trim(), client_id: val(f, 'ssoid').trim(), redirect_url: callback,
      trust_mfa: f.querySelector('#ssomfa').checked, auto_create: autoBox.checked, domains: domains.value.split(/[\s,]+/).filter(Boolean) };
    const secret = val(f, 'ssosec');
    if (secret || !c.has_secret) body.client_secret = secret;
    return body;
  };
  const fields = [
    h('p', { class: 'muted' }, 'Let people sign in with Google, Microsoft Entra ID, Authentik, Keycloak, Okta or another OpenID Connect provider. Register DNServ there as a web app with this redirect address:'),
    h('div', { class: 'row' }, h('code', { id: 'ssocb' }, callback),
      h('button', { type: 'button', class: 'link', onclick: (ev) => { navigator.clipboard.writeText(callback).then(() => { ev.target.textContent = 'Copied'; }); } }, 'Copy')),
    c.enabled && c.redirect_url !== callback ? msg('warn', 'Saved for ' + c.redirect_url + '. Saving here switches it to this address.') : null,
    h('label', { for: 'ssoname' }, 'Button name'),
    h('input', { id: 'ssoname', name: 'ssoname', type: 'text', value: c.name || '', placeholder: 'Google', maxlength: 40 }),
    h('label', { for: 'ssoiss' }, 'Issuer address'),
    h('input', { id: 'ssoiss', name: 'ssoiss', type: 'url', value: c.issuer || '', placeholder: 'https://accounts.google.com', required: true, spellcheck: 'false' }),
    h('p', { class: 'muted small' }, 'Microsoft: https://login.microsoftonline.com/<tenant id>/v2.0. Authentik: https://<host>/application/o/<app>/.'),
    h('label', { for: 'ssoid' }, 'Client ID'),
    h('input', { id: 'ssoid', name: 'ssoid', type: 'text', value: c.client_id || '', required: true, spellcheck: 'false', autocomplete: 'off' }),
    h('label', { for: 'ssosec' }, 'Client secret'),
    h('input', { id: 'ssosec', name: 'ssosec', type: 'password', autocomplete: 'new-password', placeholder: c.has_secret ? 'Saved (leave empty to keep it)' : '' }),
    h('p', { class: 'muted small' }, 'People are matched to a DNServ user whose username is their email address (checked by the provider) or their username there. After the first sign-in they stay linked to that account.'),
    h('label', { class: 'inline' }, h('input', { type: 'checkbox', id: 'ssomfa', name: 'ssomfa', checked: c.trust_mfa }), 'The provider already requires two-factor sign-in, so don\u2019t ask for DNServ\u2019s code too'),
    h('label', { class: 'inline' }, autoBox, 'Add new people as viewers the first time they sign in'),
    h('label', { for: 'ssodom' }, 'Only from these email domains'),
    domains,
    out,
    h('div', { class: 'actions' },
      h('button', { class: 'primary', type: 'submit' }, c.enabled ? 'Save' : 'Turn on'),
      h('button', { type: 'button', onclick: async (ev) => {
        const f = ev.target.closest('form');
        fill(out, h('p', { class: 'muted' }, 'Checking…'));
        try {
          const r = await api('POST', '/sso/test', read(f));
          fill(out, r.ok ? msg('ok', 'Found the provider. Its sign-in page is ' + r.authorization_endpoint + '.' + (r.warning ? ' ' + r.warning : '')) : msg('err', 'Couldn\u2019t read the provider: ' + r.error));
        } catch (e) { fill(out, msg('err', e.message)); }
      } }, 'Test'),
      c.enabled ? h('button', { type: 'button', class: 'danger', onclick: async () => {
        if (!(await ask('Turn off single sign-on? People sign in with their DNServ password and code again.', 'Turn off'))) return;
        try { await api('DELETE', '/sso'); toast('Single sign-on is off.'); route(); } catch (e) { toast(e.message, 'err'); }
      } }, 'Turn off') : null),
  ];
  return h('div', { class: 'card', id: 'card-sso' },
    h('h2', {}, 'Single sign-on ', c.enabled ? h('span', { class: 'badge ok' }, 'on' + (c.linked_users ? ' \u00b7 ' + c.linked_users + ' linked' : '')) : null),
    form({}, fields, async (f) => {
      await api('PUT', '/sso', read(f));
      toast('Single sign-on saved.');
      route();
    }));
}

// ---------- cluster ----------

const ROLES = {
  leader: ['Leader', 'ok', 'Takes changes and sends them to the other nodes.'],
  follower: ['Follower', 'ok', 'Has every change and can take over as leader.'],
  joining: ['Catching up', '', 'Getting a copy of the settings. It starts voting once it has caught up.'],
  standby: ['Never leads', '', 'Keeps a full copy and answers DNS, but never leads or votes.'],
  witness: ['Witness', 'ok', 'Votes so the cluster keeps a majority. It doesn\u2019t answer DNS.'],
  adding: ['Adding', '', 'Being added to the cluster.'],
};

async function clusterPage(main) {
  page(main, 'Servers', h('p', { class: 'muted' }, 'Loading…'));
  let data;
  try { data = await api('GET', '/cluster'); } catch (e) { return page(main, 'Servers', msg('err', e.message)); }
  const c = data.cluster;
  const nodes = c.nodes || [];
  const self = nodes.find(n => n.self) || {};
  const others = nodes.filter(n => !n.self);
  const act = async (fn, note) => { try { await fn(); if (note) toast(note); } catch (e) { toast(e.message, 'err'); } route(); };

  const status = [];
  if (c.left_out) {
    status.push(msg('err', 'This node is no longer part of its cluster (it was removed, or the cluster was recovered without it). It still answers DNS with the settings it last had. To bring it back, make a join code on a working node and use "Join another DNServ" below.'));
  } else if (!c.healthy) {
    status.push(msg('err', 'No leader: this node can’t reach enough of the cluster, so changes are paused. DNS keeps working everywhere with the current settings. Bring the missing node back, or if it’s gone for good, recover below.'));
  } else if (nodes.length === 1) {
    status.push(h('p', { class: 'muted' }, 'This DNServ runs on one server. Add a second so DNS keeps working if one goes down. Settings, accounts and blocklists stay the same on both.'));
  } else {
    status.push(msg('ok', 'All changes are shared between ' + nodes.length + ' nodes. ' + (nodes.find(n => n.leader) || {}).name + ' is leading.'));
  }
  const hasWitness = nodes.some(n => n.witness);
  if (c.healthy && nodes.length > 1) {
    status.push(h('p', {}, c.tolerates > 0
      ? 'Changes keep working with ' + c.tolerates + (c.tolerates === 1 ? ' voting node' : ' voting nodes') + ' down.'
      : 'Changes pause while any voting node is down. DNS keeps working on every node either way.'));
  }
  if (c.healthy && c.voters === 2) {
    status.push(h('p', { class: 'muted small' }, 'To keep taking changes with either node down, add a ', h('b', {}, 'witness'),
      ' on a third machine (see below). Or, if one server is more reliable, set the other to ', h('b', {}, 'Never lead'), '.'));
  } else if (c.healthy && c.voters >= 4 && c.voters % 2 === 0 && !hasWitness) {
    status.push(h('p', { class: 'muted small' }, 'With an even number of voting nodes, adding a witness lets the cluster lose one more node and keep taking changes.'));
  }

  const roleBadge = (n) => {
    const r = ROLES[n.role] || [n.role, '', ''];
    return h('span', { class: 'badge ' + r[1], title: r[2] }, r[0]);
  };
  const preferredSet = nodes.some(n => n.preferred);
  const rows = nodes.map(n => h('tr', {},
    h('td', {}, h('b', {}, n.name), n.self ? ' (this node)' : '', n.preferred ? h('span', { class: 'badge', title: 'Leads whenever it is up' }, '★ preferred') : null),
    h('td', {}, roleBadge(n)),
    h('td', {}, h('span', { class: 'dot ' + (n.reachable ? 'ok' : 'bad') }), n.reachable ? (n.behind > 20 ? n.behind + ' changes behind' : 'Up') : 'Unreachable'),
    h('td', { class: 'small' }, h('code', {}, n.addr || '—')),
    h('td', { class: 'small muted' }, n.version || ''),
    h('td', {}, c.healthy && !c.left_out ? h('div', { class: 'row' },
      h('button', { class: 'link', onclick: () => renameNode(n) }, 'Rename'),
      !n.leader && !n.never_leader && !n.witness && n.voter && (!preferredSet || n.preferred) ? h('button', { class: 'link', onclick: () => act(() => api('POST', '/cluster/transfer', { to: n.id }), n.name + ' is leading now') }, 'Make leader') : null,
      !n.never_leader && !n.witness ? h('button', { class: 'link', onclick: () => act(() => api('POST', '/cluster/preferred', { id: n.preferred ? '' : n.id }), n.preferred ? 'No preferred leader' : n.name + ' leads whenever it’s up') }, n.preferred ? 'Stop preferring' : 'Prefer as leader') : null,
      !n.witness ? h('button', { class: 'link', onclick: () => neverLead(n) }, n.never_leader ? 'Allow to lead' : 'Never lead') : null,
      !n.self && !n.leader ? h('button', { class: 'link danger', onclick: async () => (await ask('Remove ' + n.name + ' from the cluster? It stops getting changes. To add it again it needs a new join code.', 'Remove node')) && act(() => api('DELETE', '/cluster/nodes/' + n.id), n.name + ' removed') }, 'Remove') : null) : null)));

  const addCard = c.healthy && !c.left_out ? h('div', { class: 'card' }, h('h2', {}, 'Add a node'),
    h('ol', { class: 'steps-list' },
      h('li', {}, 'On the new server, start DNServ the same way as this one (the same ', h('code', {}, 'docker compose'), ' file works). Make sure port ', h('b', {}, '8081'), ' is published and open between the servers.'),
      h('li', {}, 'Open its dashboard, enter its setup code, and choose ', h('b', {}, 'No, add this server to my DNServ'), '.'),
      h('li', {}, 'Paste the join code from here. It works once, for an hour.')),
    h('p', { class: 'muted small' }, 'Adding a ', h('b', {}, 'witness'), ' instead? It\u2019s the same image on a third machine; it only votes, so it needs very little. Make a join code and the next screen shows the command to start it.'),
    form({}, [
      h('label', { for: 'host' }, 'Other nodes reach this one at'),
      h('div', { class: 'row' }, h('input', { id: 'host', name: 'host', type: 'text', value: c.advertise_learned ? (c.advertise || '').replace(/:\d+$/, '').replace(/^\[|\]$/g, '') : location.hostname, required: true, spellcheck: 'false' }), h('span', { class: 'muted' }, ':' + ((c.advertise || '').match(/:(\d+)$/) || [, '8081'])[1])),
      h('p', { class: 'muted small' }, 'This server’s address on your network. Usually the one in your browser’s address bar.'),
      h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Make a join code')),
    ], async (f) => {
      const r = await api('POST', '/cluster/join-codes', { host: val(f, 'host').trim() });
      const cmd = 'docker run -d --name dnserv-witness --restart unless-stopped \\\n  -p 8081:8081 -v dnserv-witness:/data \\\n  -e DNSERV_ROLE=witness -e DNSERV_JOIN=' + r.code + ' \\\n  ghcr.io/prezmc/dnserv:latest';
      const copy = (text) => (ev) => navigator.clipboard.writeText(text).then(() => { ev.target.textContent = 'Copied'; });
      const d = dialog('Join code', [
        h('p', {}, 'For a full node, paste this into the new server’s setup page. It works once and expires at ' + fmtTime(r.expires_at) + '.'),
        h('textarea', { class: 'code', readonly: true, 'aria-label': 'Join code' }, r.code),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'button', onclick: copy(r.code) }, 'Copy code')),
        h('details', {}, h('summary', {}, 'Starting a witness instead'),
          h('p', { class: 'small' }, 'On the third machine, run:'),
          h('textarea', { class: 'tall code', readonly: true, 'aria-label': 'Witness command' }, cmd),
          h('div', { class: 'actions' }, h('button', { type: 'button', onclick: copy(cmd) }, 'Copy command'))),
        h('div', { class: 'actions' }, h('button', { type: 'button', onclick: () => d.close() }, 'Done'))]);
      d.classList.add('wide');
      d.addEventListener('close', () => route());
    })) : null;

  const recoverCard = !c.healthy && !c.left_out && others.length ? h('div', { class: 'card' }, h('h2', {}, 'Recover with this node only'),
    h('p', {}, 'If ', others.map(n => n.name).join(' and '), ' is gone for good (broken, wiped or replaced), make this node the whole cluster. It keeps its accounts and settings and starts taking changes again.'),
    h('p', { class: 'muted small' }, 'DNServ checks first that no other node answers. It can\u2019t tell a server that is switched off from a broken link between the servers, so if the other one might still be running, fix the link instead: recovering both sides would leave two separate DNServs. The nodes left out are locked out; to use one again, join it with a new code.'),
    form({}, [
      h('label', { for: 'rpw' }, 'Your password'),
      h('input', { id: 'rpw', name: 'password', type: 'password', autocomplete: 'current-password', required: true }),
      h('div', { class: 'actions' }, h('button', { class: 'primary danger-fill', type: 'submit' }, 'Recover with ' + self.name)),
    ], async (f) => {
      const password = val(f, 'password');
      try {
        await api('POST', '/cluster/recover', { password });
      } catch (e) {
        if (!/could still be running/.test(e.message)) throw e;
        if (!(await ask(e.message + '. Recover anyway?', 'Recover anyway'))) return;
        await api('POST', '/cluster/recover', { password, accept_risk: true });
      }
      toast(self.name + ' is now the whole cluster');
      route();
    })) : null;

  const joinCard = data.can_join ? h('details', { class: 'card' }, h('summary', {}, 'Join another DNServ instead'),
    msg('warn', 'This replaces everything on this node (accounts, settings, devices and groups) with the other DNServ’s. You’ll sign in again with an account from there.'),
    form({}, [
      h('label', { for: 'jc' }, 'Join code from the other DNServ'),
      h('textarea', { id: 'jc', name: 'join', class: 'code', rows: 3, required: true, spellcheck: 'false', placeholder: 'DNSJ1-…' }),
      h('label', { for: 'jpw' }, 'Your password'),
      h('input', { id: 'jpw', name: 'password', type: 'password', autocomplete: 'current-password', required: true }),
      h('div', { class: 'actions' }, h('button', { class: 'primary danger-fill', type: 'submit' }, 'Replace and join')),
    ], async (f) => {
      if (!(await ask('Replace this node’s accounts and settings with the other DNServ’s?', 'Replace and join'))) return;
      await api('POST', '/cluster/join', { join_code: val(f, 'join'), password: val(f, 'password'), host: location.hostname });
      csrf = ''; ME = null;
      joinWaiting();
    })) : null;

  page(main, 'Servers',
    h('div', { class: 'card' }, status),
    h('div', { class: 'card scroll' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Node'), h('th', {}, 'Role'), h('th', {}, 'Status'), h('th', {}, 'Address'), h('th', {}, 'Version'), h('th', {}))),
      h('tbody', {}, rows))),
    addCard, recoverCard, joinCard);

  timer = setInterval(async () => {
    if (document.hidden || document.querySelector('dialog') || unsaved()) return;
    try {
      const fresh = await api('GET', '/cluster');
      if (JSON.stringify(strip(fresh)) !== JSON.stringify(strip(data))) route();
    } catch (_) { /* keep showing */ }
  }, 5000);
  function strip(d) { return (d.cluster.nodes || []).map(n => [n.id, n.role, n.reachable, n.leader, n.preferred, n.never_leader, n.name, n.behind > 20]).concat([d.cluster.healthy, d.cluster.left_out]); }

  async function renameNode(n) {
    // A local name for the server, so it can be opened by name (and get a
    // matching HTTPS certificate).
    let recs = null;
    try { recs = ((await api('GET', '/settings')).effective.DNS.Records || []).slice(); } catch (_) { /* no settings access */ }
    const mine = recs ? recs.find(r => r.node === n.id) : null;
    const host = (n.addr || '').replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
    const slug = (s) => s.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '');
    const suffix = (() => {
      const counts = {};
      for (const r of recs || []) { const i = r.name.indexOf('.'); if (i > 0 && !r.name.startsWith('*')) { const sfx = r.name.slice(i + 1); counts[sfx] = (counts[sfx] || 0) + 1; } }
      const best = Object.entries(counts).sort((a, b) => b[1] - a[1])[0];
      return best ? best[0] : 'home';
    })();
    const nameIn = h('input', { name: 'name', type: 'text', value: n.name, maxlength: 64, required: true, autofocus: true, 'aria-label': 'Node name' });
    const dnsIn = h('input', { id: 'nlname', name: 'lname', type: 'text', spellcheck: 'false', autocapitalize: 'off', value: mine ? mine.name : slug(n.name) + '.' + suffix });
    const ipIn = h('input', { id: 'nlip', name: 'lip', type: 'text', spellcheck: 'false', value: mine ? mine.value : (isIP(host) ? host : ''), placeholder: '192.168.1.20' });
    let touched = !!mine;
    dnsIn.addEventListener('input', () => { touched = true; });
    nameIn.addEventListener('input', () => { if (!touched) dnsIn.value = slug(nameIn.value) + '.' + suffix; });
    const tick = h('input', { type: 'checkbox', name: 'local', checked: !!mine });
    const extra = h('div', { hidden: !mine },
      h('label', { for: 'nlname' }, 'Name'), dnsIn,
      h('label', { for: 'nlip' }, 'Points to'), ipIn,
      h('p', { class: 'muted small' }, 'The server\u2019s own address. If it changes, the name follows. It\u2019s listed under Local names with your other names.'));
    tick.addEventListener('change', () => { extra.hidden = !tick.checked; });
    const d = dialog('Rename ' + n.name, form({}, [
      nameIn,
      recs && !n.witness ? [h('label', { class: 'inline' }, tick, h('span', {}, 'Also add a local name for this server')), extra] : null,
      h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save'), h('button', { type: 'button', onclick: () => d.close() }, 'Cancel')),
    ], async (f) => {
      const name = val(f, 'name').trim();
      if (recs && !n.witness) {
        const rest = recs.filter(r => r.node !== n.id);
        const want = tick.checked ? { name: dnsIn.value.trim(), value: ipIn.value.trim(), note: 'Server ' + name, node: n.id } : null;
        if (want && (!want.name || !want.value)) throw new Error('Enter a name and the address it points to.');
        const changed = want ? !mine || mine.name !== want.name || mine.value !== want.value || mine.note !== want.note : !!mine;
        if (changed) await api('PATCH', '/settings', { records: want ? rest.concat([want]) : rest });
      }
      if (name !== n.name) await api('PUT', '/cluster/nodes/' + n.id, { name });
      d.close();
      route();
    }));
  }

  async function neverLead(n) {
    if (!n.never_leader && !(await ask(n.name + ' will keep a full copy and answer DNS, but never lead or vote. ' +
      (c.voters === 2 ? 'The other node can then take changes on its own, even while ' + n.name + ' is down.' : ''), 'Never lead', false))) return;
    act(() => api('PUT', '/cluster/nodes/' + n.id, { never_leader: !n.never_leader }));
  }
}

// ---------- local names ----------

const isIP = (v) => /^[0-9.]+$/.test(v) || v.includes(':');

async function localNames(main) {
  const title = 'Local names';
  page(main, title, h('p', { class: 'muted' }, 'Loading…'));
  let s;
  try { s = await api('GET', '/settings'); } catch (e) { return page(main, title, msg('err', e.message)); }
  const recs = (s.effective.DNS.Records || []).slice();
  const router = s.effective.DNS.LocalDNS;

  const saveAll = async (next, note) => {
    await api('PATCH', '/settings', { records: next });
    toast(note);
    route();
  };
  const kind = (r) => isIP(r.value) ? (r.value.includes(':') ? 'IPv6 address' : 'Address') : 'Alias for';

  const fields = (r) => [
    h('label', { for: 'rn' }, 'Name'),
    h('input', { id: 'rn', name: 'name', type: 'text', value: r.name || '', placeholder: 'nas.home', required: true, spellcheck: 'false', autocapitalize: 'off', autofocus: true }),
    h('p', { class: 'muted small' }, 'Start with *. to cover every name below it, like *.lab.home.'),
    h('label', { for: 'rv' }, 'Points to'),
    h('input', { id: 'rv', name: 'value', type: 'text', value: r.value || '', placeholder: '192.168.1.20', required: true, spellcheck: 'false', autocapitalize: 'off' }),
    h('p', { class: 'muted small' }, 'An IP address, or another name to make this one an alias (like files.home → nas.home).'),
    h('label', { for: 'rnote' }, 'Note (optional)'),
    h('input', { id: 'rnote', name: 'note', type: 'text', value: r.note || '', maxlength: 200 }),
  ];
  const read = (f) => ({ name: val(f, 'name').trim(), value: val(f, 'value').trim(), note: val(f, 'note').trim() || undefined });

  const edit = (i) => {
    const d = dialog('Edit ' + recs[i].name, form({}, [fields(recs[i]),
      h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save'), h('button', { type: 'button', onclick: () => d.close() }, 'Cancel'))],
    async (f) => {
      const next = recs.slice();
      next[i] = Object.assign(recs[i].node ? { node: recs[i].node } : {}, read(f));
      await api('PATCH', '/settings', { records: next });
      d.close();
      toast('Saved ' + next[i].name);
      route();
    }));
  };
  const remove = async (i) => {
    if (!(await ask('Remove ' + recs[i].name + ' → ' + recs[i].value + '?', 'Remove'))) return;
    const next = recs.slice();
    next.splice(i, 1);
    try { await saveAll(next, 'Removed ' + recs[i].name); } catch (e) { toast(e.message, 'err'); }
  };

  const order = recs.map((r, i) => i).sort((a, b) => recs[a].name.localeCompare(recs[b].name) || recs[a].value.localeCompare(recs[b].value));
  const list = recs.length ? h('div', { class: 'scroll' }, h('table', {},
    h('thead', {}, h('tr', {}, h('th', {}, 'Name'), h('th', {}, 'Points to'), h('th', {}, 'Note'), h('th', {}))),
    h('tbody', {}, order.map(i => { const r = recs[i]; return h('tr', {},
      h('td', {}, h('b', {}, r.name)),
      h('td', {}, h('span', { class: 'muted small' }, kind(r) + ' '), h('code', {}, r.value)),
      h('td', { class: 'small muted' }, r.note || ''),
      h('td', {}, h('div', { class: 'row' },
        h('button', { class: 'link', onclick: () => edit(i) }, 'Edit'),
        h('button', { class: 'link danger', onclick: () => remove(i) }, 'Remove')))); }))))
    : h('p', { class: 'muted' }, 'No local names yet.');

  const add = h('div', { class: 'card' }, h('h2', {}, 'Add a name'),
    form({}, [fields({}), h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Add'))], async (f) => {
      const r = read(f);
      await saveAll(recs.concat([r]), r.name + ' now points to ' + r.value);
    }));

  page(main, title,
    h('p', { class: 'muted' }, 'Give names to things on your network, like nas.home or printer.office. Every DNServ node answers them, before blocklists and before asking the internet. They’re part of settings history and backups.'),
    h('div', { class: 'card' }, h('h2', {}, 'Your names'), list,
      h('p', { class: 'muted small' }, 'Pick names under a domain you control, or under .home.arpa, .home, .lan or .internal. A name here overrides the real one on the internet for your devices.')),
    add,
    h('div', { class: 'card', id: 'card-router' }, h('h2', {}, 'Names from your router'),
      h('p', { class: 'muted' }, 'DNServ can ask your router what each device is called, so Devices and the Query log show names instead of numbers, and it sends lookups for other local names (like printer.lan) there. Names on this page win over the router’s.'),
      form({ 'data-track': true }, [
        h('label', { for: 'localdns' }, 'Your router\u2019s address'),
        h('input', { id: 'localdns', name: 'localdns', type: 'text', value: router || '', placeholder: '192.168.1.1', spellcheck: 'false' }),
        h('p', { class: 'muted small' }, 'Usually the address you type to open your router\u2019s settings. Leave empty to turn this off.'),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save')),
      ], async (f) => {
        const v = val(f, 'localdns').trim();
        if (v === (router || '')) return 'Nothing changed.';
        await api('PATCH', '/settings', { local_dns: v });
        setTimeout(route, 900);
        return 'Saved. Changes apply right away.';
      })));
  main.append(forwardCard(s.effective.DNS.ForwardZones || []));
  const card = hashParams().get('card');
  const el = card && document.getElementById('card-' + card);
  if (el) { el.scrollIntoView({ block: 'start' }); el.classList.add('flash'); }
}

// forwardCard lists domains sent to their own DNS servers (a work
// network, a lab), with add, edit and remove.
function forwardCard(zones) {
  const shown = (u) => u.replace(/^udp:\/\//, '').replace(/:53$/, '').replace(/^\[(.*)\]$/, '$1');
  const fields = (z) => [
    h('label', { for: 'fzd' }, 'Domain'),
    h('input', { id: 'fzd', name: 'domain', type: 'text', value: z.domain || '', placeholder: 'corp.example', required: true, spellcheck: 'false', autocapitalize: 'off', autofocus: true }),
    h('p', { class: 'muted small' }, 'The domain and every name below it. For reverse lookups of a network, use its reverse domain, like 10.in-addr.arpa.'),
    h('label', { for: 'fzs' }, 'DNS servers'),
    h('input', { id: 'fzs', name: 'servers', type: 'text', value: (z.servers || []).map(shown).join(', '), placeholder: '10.0.0.53, 10.0.0.54', required: true, spellcheck: 'false', autocapitalize: 'off' }),
    h('p', { class: 'muted small' }, 'Tried in order. An address, or an encrypted server like tls://dns.corp.example.'),
    h('label', { for: 'fzn' }, 'Note (optional)'),
    h('input', { id: 'fzn', name: 'note', type: 'text', value: z.note || '', maxlength: 200 }),
  ];
  const read = (f) => ({ domain: val(f, 'domain').trim(), servers: val(f, 'servers').split(/[\s,]+/).filter(Boolean), note: val(f, 'note').trim() || undefined });
  const save = async (next, note) => { await api('PATCH', '/settings', { forward_zones: next }); toast(note); route(); };
  const edit = (i) => {
    const d = dialog('Edit ' + zones[i].domain, form({}, [fields(zones[i]),
      h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save'), h('button', { type: 'button', onclick: () => d.close() }, 'Cancel'))],
    async (f) => { const next = zones.slice(); next[i] = read(f); await api('PATCH', '/settings', { forward_zones: next }); d.close(); toast('Saved ' + next[i].domain); route(); }));
  };
  const remove = async (i) => {
    if (!(await ask('Stop sending ' + zones[i].domain + ' to its own servers?', 'Remove'))) return;
    const next = zones.slice(); next.splice(i, 1);
    try { await save(next, 'Removed ' + zones[i].domain); } catch (e) { toast(e.message, 'err'); }
  };
  const list = zones.length ? h('div', { class: 'scroll' }, h('table', {},
    h('thead', {}, h('tr', {}, h('th', {}, 'Domain'), h('th', {}, 'Sent to'), h('th', {}, 'Note'), h('th', {}))),
    h('tbody', {}, zones.map((z, i) => h('tr', {},
      h('td', {}, h('b', {}, z.domain)),
      h('td', {}, (z.servers || []).map((u, j) => [j ? ', ' : '', h('code', {}, shown(u))])),
      h('td', { class: 'small muted' }, z.note || ''),
      h('td', {}, h('div', { class: 'row' },
        h('button', { class: 'link', onclick: () => edit(i) }, 'Edit'),
        h('button', { class: 'link danger', onclick: () => remove(i) }, 'Remove'))))))))
    : null;
  return h('div', { class: 'card', id: 'card-forward' }, h('h2', {}, 'Domains with their own DNS servers'),
    h('p', { class: 'muted' }, 'Send a domain to the DNS servers that know it, such as a work network over VPN (corp.example → 10.0.0.53) or a lab. Lookups for it skip your usual upstream and the router, and are still filtered and cached.'),
    list,
    form({}, [fields({}), h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Add domain'))], async (f) => {
      const z = read(f);
      await save(zones.concat([z]), z.domain + ' now goes to ' + z.servers.join(', '));
    }));
}

// ---------- backups & history ----------

// apiForm posts a multipart form (a file upload).
async function apiForm(path, fd) {
  const r = await fetch('/api/v1' + path, { method: 'POST', body: fd, credentials: 'same-origin', headers: csrf ? { 'X-CSRF-Token': csrf } : {} });
  const text = await r.text();
  let data = null;
  if (text) { try { data = JSON.parse(text); } catch (_) { /* not JSON */ } }
  if (!r.ok) throw new Error((data && data.error) || ('Request failed (HTTP ' + r.status + ')'));
  return data;
}

// fetchFile downloads a file from the API and saves it.
async function fetchFile(method, path) {
  const r = await fetch('/api/v1' + path, { method, credentials: 'same-origin', headers: csrf ? { 'X-CSRF-Token': csrf } : {} });
  if (!r.ok) {
    let m = 'Download failed (HTTP ' + r.status + ')';
    try { m = (await r.json()).error || m; } catch (_) { /* keep */ }
    throw new Error(m);
  }
  const name = ((r.headers.get('Content-Disposition') || '').match(/filename="([^"]+)"/) || [, 'dnserv-backup.dnsbak'])[1];
  const a = h('a', { href: URL.createObjectURL(await r.blob()), download: name });
  document.body.append(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

function fmtSize(n) {
  if (n < 1024) return n + ' B';
  if (n < 1 << 20) return (n / 1024).toFixed(0) + ' KB';
  return (n / (1 << 20)).toFixed(1) + ' MB';
}

const shown = (v) => (v === 'present' ? 'Exists' : v || '\u2014');

// settingName turns "settings.filtering.block_mode" into "Filtering › block mode".
function settingName(path) {
  const parts = path.split('.');
  const kind = parts.shift();
  const nice = parts.map(p => p.replace(/_/g, ' '));
  if (kind === 'devices') nice[0] = 'Device “' + nice[0] + '”';
  if (kind === 'groups') nice[0] = 'Group “' + nice[0] + '”';
  if (nice.length) nice[0] = nice[0].charAt(0).toUpperCase() + nice[0].slice(1);
  return nice.join(' › ');
}

function passphraseFields(label) {
  return [
    h('label', { for: 'pp' }, label || 'Backup passphrase'),
    h('input', { id: 'pp', name: 'pp', type: 'password', autocomplete: 'new-password', minlength: 12, required: true }),
    h('p', { class: 'muted small' }, 'At least 12 characters. Four or five random words works well. Use a different one from your password.'),
    h('label', { for: 'pp2' }, 'Confirm passphrase'),
    h('input', { id: 'pp2', name: 'pp2', type: 'password', autocomplete: 'new-password', required: true }),
    h('label', { for: 'bpw' }, 'Your DNServ password'),
    h('input', { id: 'bpw', name: 'password', type: 'password', autocomplete: 'current-password', required: true }),
  ];
}

// ---------- updates ----------

const shortRev = (r) => (r ? r.slice(0, 7) : '?');
const STEP_TEXT = { waiting: 'Waiting', updating: 'Updating', restarting: 'Restarting', done: 'Updated', skipped: 'Skipped', failed: 'Didn’t update' };
const STEP_CLASS = { done: 'ok', failed: 'bad', updating: 'accent', restarting: 'accent' };

const SETUP_CMD = 'sudo docker run --rm --pull always -u 0 -v /var/run/docker.sock:/var/run/docker.sock ghcr.io/prezmc/dnserv -install-updater';

async function updatesPage(main) {
  page(main, 'Updates', h('p', { class: 'muted' }, 'Loading…'));
  let v;
  const backupNote = (x) => x.backups_on ? 'A backup of your settings and accounts is saved first.' : 'Backups aren\u2019t set up, so no backup is made first (see Backups & restore).';
  let lost = 0;
  const load = async () => {
    try { v = await api('GET', '/updates'); lost = 0; } catch (e) {
      // While this server restarts itself the page can't reach it.
      if (v && v.rollout && v.rollout.state === 'running') { lost++; return draw(true); }
      return page(main, 'Updates', msg('err', e.message));
    }
    updateSeen = { at: Date.now(), available: !!(v.available && !v.skipped) };
    const b = document.getElementById('nav-update');
    if (b) b.hidden = !updateSeen.available;
    draw(false);
  };
  const act = async (fn, note) => { try { v = await fn(); if (note) toast(note); draw(false); } catch (e) { toast(e.message, 'err'); load(); } };

  const draw = (restarting) => {
    const nodes = v.nodes || [];
    const rel = v.latest;
    const ro = v.rollout;
    const running = ro && ro.state === 'running';
    const behind = nodes.filter(n => n.behind);
    const out = [];

    if (restarting) {
      out.push(msg('warn', 'This server is restarting on the new version. This page reconnects by itself' + (lost > 20 ? '; it is taking longer than usual, so check the server if it doesn’t come back.' : '.')));
    }
    // What's out.
    const head = h('div', { class: 'card' }, h('h2', {}, 'Newest version'));
    if (!rel) {
      head.append(v.check_error ? msg('err', 'Couldn’t check for a new version: ' + v.check_error) : h('p', { class: 'muted' }, v.prefs.no_check ? 'Checking for new versions is turned off.' : 'Not checked yet.'));
    } else {
      head.append(h('p', {}, h('b', {}, rel.version && /^\d/.test(rel.version) ? 'Version ' + rel.version : 'Build ' + shortRev(rel.revision)),
        rel.created ? h('span', { class: 'muted' }, ', published ' + fmtTime(rel.created)) : null),
        v.available && v.skipped ? msg('warn', 'You rolled back from this version, so it isn\u2019t offered or installed automatically. The next newer version will be.')
          : v.available ? msg('warn', behind.length === nodes.length ? 'A new version is available.' : behind.length + ' of ' + nodes.length + ' servers can be updated.')
          : msg('ok', 'Every server runs the newest version.'));
      if (v.check_error) head.append(msg('err', 'The last check failed: ' + v.check_error));
    }
    if (v.releases && v.releases.length) {
      head.append(h('h3', {}, 'What’s new'), ...v.releases.map(r => h('div', { class: 'release' },
        h('p', {}, h('b', {}, r.name || 'DNServ ' + r.version), r.published ? h('span', { class: 'muted small' }, ' ' + new Date(r.published).toLocaleDateString()) : null,
          r.url ? [' ', h('a', { class: 'small', href: r.url, target: '_blank', rel: 'noopener' }, 'Release notes')] : null),
        r.items && r.items.length ? h('ul', { class: 'changes' }, r.items.slice(0, 12).map(t => h('li', {}, t)), r.items.length > 12 ? h('li', { class: 'muted' }, 'and ' + (r.items.length - 12) + ' more in the release notes') : null) : r.text ? h('p', { class: 'small' }, r.text) : null)));
    } else if (v.changes && v.changes.items && v.changes.items.length) {
      head.append(h('h3', {}, 'What’s new'),
        h('ul', { class: 'changes' }, v.changes.items.map(t => h('li', {}, t))),
        v.changes.url ? h('p', { class: 'small' }, h('a', { href: v.changes.url, target: '_blank', rel: 'noopener' }, 'All ' + v.changes.total + ' changes on GitHub')) : null);
    }
    head.append(h('div', { class: 'row' },
      v.can_install && !running ? h('button', { class: 'primary', onclick: async () => {
        const n = behind.filter(x => x.updater).length;
        const text = n > 1
          ? 'Install the new version on ' + n + ' servers? They update one at a time, and each must answer DNS again before the next starts, so your network keeps DNS throughout. If one fails to start, it goes back to the old version and the rest are left alone.'
          : 'Install the new version? DNS on this server stops for a few seconds while it restarts' + (nodes.filter(x => !x.witness).length > 1 ? ' (your other server keeps answering)' : '') + '. If the new version fails to start, the old one comes back.';
        if (await ask(text + ' ' + backupNote(v), 'Install', false)) act(() => api('POST', '/updates/install', {}), 'Installing');
      } }, v.skipped ? 'Install anyway' : 'Install update') : null,
      h('button', { onclick: () => act(() => api('POST', '/updates/check'), 'Checked') }, 'Check now')));
    out.push(head);

    // A rollout in progress, or the last one.
    if (ro) {
      out.push(h('div', { class: 'card' }, h('h2', {}, running ? (ro.rollback ? 'Rolling back' : 'Installing') : (ro.rollback ? 'Last rollback' : 'Last update')),
        h('p', { class: 'muted small' }, (ro.rollback ? 'Back from build ' : 'Build ') + shortRev(ro.revision) + ', started ' + fmtTime(ro.started) + ' by ' + ro.by),
        ro.message ? msg(ro.state === 'failed' ? 'err' : 'ok', ro.message) : null,
        h('p', { class: 'small' }, ro.backup
          ? ['Backup made first: ', h('code', {}, ro.backup), ro.backup_on ? ' on ' + ro.backup_on : '', ' (', h('a', { href: '#/backups' }, 'Backups & restore'), ').']
          : h('span', { class: 'muted' }, 'No backup was made first: backups aren\u2019t set up.')),
        v.can_rollback && !running ? h('div', { class: 'row' }, h('button', { onclick: async () => {
          const n = ro.steps.filter(x => x.state === 'done').length;
          const text = 'Put ' + (n > 1 ? 'the ' + n + ' updated servers' : 'this server') + ' back on the version ' + (n > 1 ? 'they' : 'it') + ' ran before (build ' + shortRev((ro.steps.find(x => x.state === 'done') || {}).from) + ')? ' +
            (n > 1 ? 'They go back one at a time, so DNS keeps working. ' : '') + 'Build ' + shortRev(ro.revision) + ' won\u2019t be offered or installed automatically again; the next newer version will. ' +
            'Settings, accounts and history stay as they are now.' + (ro.backup ? ' To also put settings back as they were before the update, restore ' + ro.backup + ' under Backups & restore afterwards.' : '') + ' ' + backupNote(v);
          if (await ask(text, 'Roll back')) act(() => api('POST', '/updates/rollback'), 'Rolling back');
        } }, 'Roll back this update')) : null,
        h('table', {}, h('tbody', {}, ro.steps.map(s => h('tr', {},
          h('td', {}, h('b', {}, s.name), s.self ? ' (this server)' : ''),
          h('td', {}, h('span', { class: 'badge ' + (STEP_CLASS[s.state] || '') }, STEP_TEXT[s.state] || s.state)),
          h('td', { class: 'small muted' }, s.message || '')))))));
    }

    // Each server.
    const rows = nodes.map(n => h('tr', {},
      h('td', {}, h('b', {}, n.name), n.self ? ' (this server)' : '', n.witness ? h('span', { class: 'badge' }, 'witness') : null),
      h('td', {}, !n.reachable ? h('span', { class: 'muted' }, 'Unreachable') : h('span', {}, n.release ? h('b', {}, n.release + ' ') : null, h('code', {}, shortRev(n.revision)),
        n.created ? h('span', { class: 'muted small' }, ' ' + new Date(n.created).toLocaleDateString()) : null)),
      h('td', {}, !n.reachable ? '' : n.behind ? h('span', { class: 'badge warn' }, 'Update available') : rel ? h('span', { class: 'badge ok' }, 'Up to date') : ''),
      h('td', { class: 'small' }, !n.reachable ? (n.error || '') : n.updater
        ? (n.updater.error ? h('span', { class: 'warn-text' }, n.updater.error) : n.updater.pinned ? h('span', { class: 'muted' }, 'Pinned to one version') : h('span', {}, h('span', { class: 'dot ok' }), ' One-click updates on', n.updater.self_update ? null : h('span', { class: 'warn-text' }, 'Updater is out of date (below)')))
        : h('span', { class: 'warn-text' }, 'Needs one-time setup (below)'))));
    out.push(h('div', { class: 'card' }, h('h2', {}, nodes.length > 1 ? 'Servers' : 'This server'),
      h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Server'), h('th', {}, 'Version'), h('th', {}, ''), h('th', {}, 'Updates'))), h('tbody', {}, rows)))));

    const setup = nodes.filter(n => n.reachable && !n.updater);
    if (setup.length) {
      const names = setup.map(n => n.name);
      out.push(h('div', { class: 'card' }, h('h2', {}, 'One-time setup for one-click updates'),
        h('p', {}, 'DNServ can’t install updates by itself on ', h('b', {}, names.join(' and ')), ': on purpose it has no access to Docker, so it can’t replace its own container. A small helper (the updater) does that, and it has to be started once from the server itself. Sign in to ',
          names.length > 1 ? 'each of those servers' : 'that server', ' and paste this one line:'),
        h('pre', { class: 'pre' }, h('code', {}, SETUP_CMD)),
        h('div', { class: 'row' }, h('button', { type: 'button', onclick: (ev) => navigator.clipboard.writeText(SETUP_CMD).then(() => { ev.target.textContent = 'Copied'; }) }, 'Copy command')),
        h('p', { class: 'muted small' }, 'It starts the updater and restarts DNServ connected to it, keeping all settings (DNS on that server stops for a few seconds; do one server at a time). Your compose file isn’t changed. After that, updates happen here. The updater has no network port and can only update the DNServ container next to it, but it holds the Docker socket, which gives full control of that server’s Docker.',
          ' Rather not? Skip it: this page still tells you when a new version is out. ', h('a', { href: 'https://github.com/prezmc/DNServ/blob/main/docs/updates.md', target: '_blank', rel: 'noopener' }, 'More about updates'))));
    }

    // Updaters from before they kept themselves current.
    const stale = nodes.filter(n => n.reachable && n.updater && !n.updater.error && !n.updater.pinned && !n.updater.self_update);
    if (stale.length) {
      const names = stale.map(n => n.name);
      out.push(h('div', { class: 'card' }, h('h2', {}, 'Bring the updater up to date'),
        h('p', {}, 'The updater on ', h('b', {}, names.join(' and ')), ' is an older version that never updates itself. Newer updaters move to the same version as DNServ after every update, so this is needed only once. Sign in to ',
          names.length > 1 ? 'each of those servers' : 'that server', ' and paste the same one line as for setting it up:'),
        h('pre', { class: 'pre' }, h('code', {}, SETUP_CMD)),
        h('div', { class: 'row' }, h('button', { type: 'button', onclick: (ev) => navigator.clipboard.writeText(SETUP_CMD).then(() => { ev.target.textContent = 'Copied'; }) }, 'Copy command')),
        h('p', { class: 'muted small' }, 'It only replaces the updater container; DNServ and its DNS keep running. Updating the ', h('code', {}, 'dnserv-updater'), ' container from a container dashboard does the same.')));
    }

    // Preferences.
    const p = v.prefs || {};
    const hours = Array.from({ length: 24 }, (_, i) => h('option', { value: i, selected: i === (p.auto_hour || 0) }, String(i).padStart(2, '0') + ':00'));
    out.push(h('div', { class: 'card' }, h('h2', {}, 'Settings'),
      form({}, [
        h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'check', checked: !p.no_check }), ' Check for new versions every 6 hours'),
        h('p', { class: 'muted small' }, 'Each server asks the image registry (', h('code', {}, 'ghcr.io'), ') which image is newest. Nothing about your network is sent.'),
        h('label', {}, 'Follow', h('select', { name: 'channel' },
          h('option', { value: 'stable', selected: p.channel !== 'latest' }, 'Releases (recommended)'),
          h('option', { value: 'latest', selected: p.channel === 'latest' }, 'Every change, as soon as it is merged'))),
        h('p', { class: 'muted small' }, 'Releases are versions marked ready, with release notes. Every change gets fixes sooner but has had less time in use.'),
        h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'auto', checked: !!p.auto }), ' Install new versions automatically, at'),
        h('select', { name: 'hour', 'aria-label': 'Hour' }, hours),
        h('p', { class: 'muted small' }, 'Servers that have the updater update one at a time, the same as the button above, in your time zone (System → General). Pick an hour when the network is quiet.'),
        h('button', { class: 'primary', type: 'submit' }, 'Save'),
      ], async (f) => {
        const np = { no_check: !f.elements.check.checked, auto: f.elements.auto.checked, auto_hour: Number(f.elements.hour.value), channel: f.elements.channel.value === 'latest' ? 'latest' : '' };
        await api('PUT', '/updates/prefs', np);
        v.prefs = Object.assign({}, p, np);
        if (np.channel !== (p.channel || '')) { await api('POST', '/updates/check').then(x => { v = x; draw(false); }).catch(() => {}); }
        return 'Saved';
      })));
    page(main, 'Updates', out);
  };
  await load();
  timer = setInterval(() => {
    if (document.hidden || document.querySelector('dialog[open]') || document.activeElement && document.activeElement.closest('form')) return;
    if (v && v.rollout && v.rollout.state === 'running') load();
  }, 3000);
}

async function backupsPage(main) {
  const title = 'Backups & restore';
  page(main, title, h('p', { class: 'muted' }, 'Loading…'));
  let vers, bk;
  try { [vers, bk] = await Promise.all([api('GET', '/config/versions'), api('GET', '/backups')]); } catch (e) { return page(main, title, msg('err', e.message)); }

  // Settings history.
  const compare = async (v) => {
    let d;
    try { d = await api('GET', '/config/versions/' + v.id); } catch (e) { return toast(e.message, 'err'); }
    const ch = d.changes || [];
    const dl = dialog('Go back to ' + fmtTime(v.time) + '?', [
      h('p', { class: 'muted' }, 'Version ' + v.id + ': ' + v.summary + ' (' + v.actor + ')'),
      ch.length ? h('div', { class: 'scroll' }, h('table', {},
        h('thead', {}, h('tr', {}, h('th', {}, 'Setting'), h('th', {}, 'Now'), h('th', {}, 'After going back'))),
        h('tbody', {}, ch.map(c => h('tr', {}, h('td', {}, settingName(c.path)), h('td', { class: 'small' }, shown(c.now)), h('td', { class: 'small' }, shown(c.then)))))))
        : msg('ok', 'This version is the same as your current settings.'),
      h('p', { class: 'muted small' }, 'Accounts and API tokens stay as they are. Going back is recorded as a new version, so you can undo it.'),
      h('div', { class: 'actions' },
        ch.length ? h('button', { class: 'primary', type: 'button', onclick: async () => {
          try { await api('POST', '/config/versions/' + v.id + '/restore', {}); toast('Settings are back to how they were on ' + fmtTime(v.time)); dl.close(); } catch (e) { toast(e.message, 'err'); }
        } }, 'Go back to this version') : null,
        h('button', { type: 'button', autofocus: true, onclick: () => dl.close() }, 'Cancel'))]);
    dl.classList.add('wide');
    dl.addEventListener('close', () => route());
  };
  const history = h('div', { class: 'card' }, h('h2', {}, 'Settings history'),
    h('p', { class: 'muted' }, 'DNServ keeps the last ' + vers.max + ' versions of your settings, devices and groups, on every node. Look at what changed and go back to any of them. Accounts aren’t part of this, so going back never brings back an old password.'),
    vers.versions.length ? h('div', { class: 'scroll' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'When'), h('th', {}, 'Who'), h('th', {}, 'What changed'), h('th', {}))),
      h('tbody', {}, vers.versions.map(v => h('tr', {},
        h('td', { class: 'nowrap' }, fmtTime(v.time)), h('td', {}, v.actor), h('td', {}, v.summary),
        h('td', {}, v.id === vers.current ? h('span', { class: 'badge' }, 'current') : h('button', { class: 'link', onclick: () => compare(v) }, 'Compare and go back')))))))
      : h('p', { class: 'muted' }, 'No changes yet. Each change you save from now on appears here.'));

  // Backups.
  const files = bk.files || [];
  const whereName = { local: 'This server', offsite: 'Mounted folder', smb: 'Network share', s3: 'S3 storage' };
  const count = (w) => files.filter(x => x.where === w);

  const backupCard = !bk.configured ? setupBackups() : scheduleCard();

  function setupBackups() {
    return h('div', { class: 'card highlight' }, h('h2', {}, 'Set up backups'),
      h('p', {}, 'A backup holds your accounts, settings, devices, groups and settings history in one file, encrypted with a passphrase you choose. Use one to rebuild DNServ on a new server, or to undo a mistake.'),
      msg('warn', 'Write the passphrase down somewhere safe, like a password manager. DNServ doesn’t keep it, so without it nobody, including you, can open a backup.'),
      form({}, [passphraseFields(), h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Set up backups'))], async (f) => {
        if (val(f, 'pp') !== val(f, 'pp2')) throw new Error("The passphrases don't match.");
        await api('POST', '/backups/passphrase', { passphrase: val(f, 'pp'), password: val(f, 'password') });
        toast('Backups are set up');
        route();
      }));
  }

  function scheduleCard() {
    return [destinationsCard(), h('div', { class: 'card' }, h('h2', {}, 'Backups'),
      h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'button', onclick: async (ev) => {
        ev.target.disabled = true;
        try { await fetchFile('POST', '/backups/download'); } catch (e) { toast(e.message, 'err'); }
        ev.target.disabled = false;
      } }, 'Download a backup now')),
      form({ 'data-track': true }, [
        h('h3', {}, 'Automatic backups'),
        h('label', { for: 'every' }, 'How often'),
        h('select', { id: 'every', name: 'every' },
          h('option', { value: '', selected: !bk.every }, 'Off (download by hand only)'),
          h('option', { value: 'daily', selected: bk.every === 'daily' }, 'Every day'),
          h('option', { value: 'weekly', selected: bk.every === 'weekly' }, 'Every week, on Sunday')),
        h('label', { for: 'at' }, 'At'),
        h('input', { id: 'at', name: 'at', type: 'time', value: bk.at || '03:00' }),
        h('p', { class: 'muted small' }, 'In ', h('b', {}, bk.time_zone), ' time, the same as group schedules.', can('network.manage') ? [' ', h('a', { href: '#/general?card=timezone' }, 'Change')] : null),
        h('label', { for: 'keep' }, 'Keep the last'),
        h('div', { class: 'row' }, h('input', { id: 'keep', name: 'keep', type: 'number', min: 1, max: 365, value: bk.keep || bk.default_keep }), h('span', { class: 'muted' }, 'backups, in each place they go')),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save schedule')),
      ], async (f) => {
        await api('PUT', '/backups/schedule', { every: val(f, 'every'), at: val(f, 'at'), keep: parseInt(val(f, 'keep'), 10) || 0, offsite: bk.offsite || '' });
        setTimeout(route, 900);
        return val(f, 'every') ? 'Saved. Backups run ' + (val(f, 'every') === 'daily' ? 'every day' : 'every Sunday') + ' at ' + val(f, 'at') + '.' : 'Saved. Automatic backups are off.';
      }),
      h('details', {}, h('summary', {}, 'Change the backup passphrase'),
        h('p', { class: 'muted small' }, 'New backups use the new passphrase. Backups you already have still open with the old one, so keep it until they’re no longer needed.'),
        form({}, [passphraseFields('New backup passphrase'), h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Change passphrase'))], async (f) => {
          if (val(f, 'pp') !== val(f, 'pp2')) throw new Error("The passphrases don't match.");
          await api('POST', '/backups/passphrase', { passphrase: val(f, 'pp'), password: val(f, 'password') });
          f.reset();
          return 'Changed. New backups use the new passphrase.';
        }))),
    savedCard()];
  }

  // Where backups go: one tile per destination, each with its state.
  function destinationsCard() {
    const ups = bk.uploads || {};
    const errs = bk.remote_errors || {};
    const tile = (o) => {
      const fs = count(o.where);
      let state = ['', 'Off'];
      if (o.on) {
        const err = (o.last && o.last.error) || errs[o.where];
        state = err ? ['bad', 'Problem'] : ['ok', 'On'];
      }
      return h('div', { class: 'dest' + (o.on ? ' on' : '') },
        h('div', { class: 'dest-head' }, h('span', { class: 'dest-icon' }, svg('svg', { viewBox: '0 0 24 24', class: 'ico', 'aria-hidden': 'true' }, svg('path', { d: o.icon }))), h('b', {}, o.title),
          h('span', { class: 'pill ' + state[0] }, h('span', { class: 'dot' }), state[1])),
        h('p', { class: 'small' }, o.on ? o.where_text : o.blurb),
        o.on ? h('p', { class: 'small muted' }, fs.length ? fs.length + ' backup' + (fs.length === 1 ? '' : 's') + ', newest ' + fmtTime(fs[0].created) : (bk.every ? 'No backups there yet. The next scheduled one goes here too.' : 'No backups there yet.')) : null,
        o.last && o.last.error ? h('p', { class: 'small bad-text' }, 'Last copy failed ' + fmtTime(o.last.at) + ': ' + o.last.error) : null,
        errs[o.where] ? h('p', { class: 'small bad-text' }, 'Couldn’t list it: ' + errs[o.where]) : null,
        o.action ? h('div', { class: 'actions' },
          h('button', { class: o.on ? '' : 'primary', type: 'button', onclick: o.action }, o.on ? 'Change' : 'Set up'),
          o.on && o.copy ? h('button', { class: 'link', type: 'button', onclick: o.copy }, 'Copy a backup now') : null) : null);
    };
    return h('div', { class: 'card' }, h('h2', {}, 'Where backups go'),
      h('p', { class: 'muted' }, 'Every server always keeps its own copies. Add a place off the server, so a dead disk or a lost server doesn’t take your backups with it. The leading server sends one copy of each scheduled backup to each place that’s on.'),
      !bk.offsite && !bk.smb && !bk.s3 ? msg('warn', 'Backups are only on the servers themselves right now. Set up a network share or S3 storage to keep a copy somewhere else.') : null,
      h('div', { class: 'dests' },
        tile({ where: 'local', icon: 'M3 4h18v7H3zM3 13h18v7H3zM7 7.5h.01M7 16.5h.01', title: 'This server', on: true, where_text: h('span', {}, 'Always on, in ', h('code', {}, bk.dir || '/data/backups'), ' on each server.') }),
        tile({ where: 'smb', icon: 'M3 6h18v12H3zM3 10h18M7 14h4M12 18v3M8 21h8', title: 'Network share', on: !!bk.smb, last: ups.smb, blurb: 'A shared folder on your NAS or a Windows PC, reached over SMB. Nothing to mount.',
          where_text: bk.smb ? h('code', {}, bk.smb.where) : null, action: smbDialog, copy: () => copyNow('smb', bk.smb && bk.smb.where) }),
        tile({ where: 's3', icon: 'M7 18h10a4 4 0 0 0 .5-8A6 6 0 0 0 6 9a4.5 4.5 0 0 0 1 9z', title: 'S3 storage', on: !!bk.s3, last: ups.s3, blurb: 'Amazon S3, Backblaze B2, Cloudflare R2, Wasabi, MinIO or any S3-compatible storage.',
          where_text: bk.s3 ? h('span', {}, 'Bucket ', h('code', {}, bk.s3.bucket + (bk.s3.prefix ? '/' + bk.s3.prefix : '')), bk.s3.endpoint ? [' at ', h('code', {}, bk.s3.endpoint)] : null) : null,
          action: s3Dialog, copy: () => copyNow('s3', bk.s3 && bk.s3.bucket) }),
        tile({ where: 'offsite', icon: 'M3 6h6l2 2h10v11H3z', title: 'Mounted folder', on: !!bk.offsite, blurb: 'A folder from another disk or a NAS that you mount into the container yourself.',
          where_text: bk.offsite ? h('code', {}, bk.offsite) : null, action: folderDialog })));
  }

  async function copyNow(where, name) {
    try { await api('POST', '/backups/' + where + '/upload', {}); toast('Copied a backup to ' + name); route(); } catch (e) { toast(e.message, 'err'); }
  }

  function savedCard() {
    return h('div', { class: 'card' }, h('h2', {}, 'Saved backups'),
      files.length ? h('div', { class: 'scroll' }, h('table', {},
        h('thead', {}, h('tr', {}, h('th', {}, 'Made'), h('th', {}, 'By server'), h('th', {}, 'Where'), h('th', {}, 'Size'), h('th', {}))),
        h('tbody', {}, files.map(x => h('tr', {},
          h('td', { class: 'nowrap' }, fmtTime(x.created)), h('td', {}, x.node || '—'),
          h('td', {}, whereName[x.where] || x.where), h('td', { class: 'small muted' }, fmtSize(x.size)),
          h('td', {}, h('button', { class: 'link', onclick: () => fetchFile('GET', '/backups/files/' + x.where + '/' + encodeURIComponent(x.name)).catch(e => toast(e.message, 'err')) }, 'Download')))))))
        : h('p', { class: 'muted' }, bk.every ? 'None yet. The first one is made at the next scheduled time.' : 'None saved yet. Turn on automatic backups, or download one now.'));
  }

  // turnOff is a "Turn off" button for a destination dialog.
  const turnOff = (dl, label, run) => h('button', { class: 'link', type: 'button', onclick: async () => {
    if (!(await ask('Stop sending backups to ' + label + '? Backups already there stay.', 'Stop'))) return;
    try { await run(); toast('Turned off'); dl.close(); } catch (e) { toast(e.message, 'err'); }
  } }, 'Turn off');

  function smbDialog() {
    const t = bk.smb || {};
    let dl;
    dl = dialog('Network share', [
      h('p', { class: 'muted small' }, 'A shared folder on a NAS or a Windows PC, reached directly over SMB 2 or newer, so nothing has to be mounted on the server.'),
      form({}, [
        h('label', { for: 'smbsv' }, 'Share'),
        h('input', { id: 'smbsv', name: 'server', type: 'text', value: bk.smb ? t.where : '', placeholder: '\\\\nas.local\\backups\\dnserv  or  smb://192.168.1.50/backups', spellcheck: 'false', required: true }),
        h('p', { class: 'muted small' }, 'Server, share and (optionally) a folder inside it, written the way Windows or macOS show it. Add :port after the server if it doesn’t use 445.'),
        h('label', { for: 'smbus' }, 'User name'),
        h('input', { id: 'smbus', name: 'user', type: 'text', value: t.user || '', autocomplete: 'off', spellcheck: 'false', required: true }),
        h('label', { for: 'smbpw' }, 'Password'),
        h('input', { id: 'smbpw', name: 'password', type: 'password', autocomplete: 'off', placeholder: t.password_set ? 'Saved. Leave empty to keep it.' : '' }),
        h('label', { for: 'smbdm' }, 'Domain or workgroup (usually empty)'),
        h('input', { id: 'smbdm', name: 'domain', type: 'text', value: t.domain || '', spellcheck: 'false' }),
        h('p', { class: 'muted small' }, 'Use an account that can only reach this share. The password is kept on your servers, never shown again, and isn’t included in backups.'),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Check and save'),
          h('button', { type: 'button', onclick: () => dl.close() }, 'Cancel'),
          bk.smb ? turnOff(dl, t.where, () => api('PUT', '/backups/smb', { server: '' })) : null),
      ], async (f) => {
        await api('PUT', '/backups/smb', { server: val(f, 'server').trim(), user: val(f, 'user').trim(), password: val(f, 'password'), domain: val(f, 'domain').trim() });
        toast('Checked: DNServ can write, read and delete there. Saved.');
        dl.close();
      })]);
    dl.addEventListener('close', () => route());
  }

  function s3Dialog() {
    const t = bk.s3 || {};
    let dl;
    dl = dialog('S3 storage', [
      h('p', { class: 'muted small' }, 'Works with Amazon S3, Backblaze B2, Cloudflare R2, Wasabi, MinIO and other S3-compatible storage. Backups are encrypted with your passphrase before they leave the server.'),
      form({}, [
        h('label', { for: 's3ep' }, 'Endpoint'),
        h('input', { id: 's3ep', name: 'endpoint', type: 'text', value: t.endpoint || '', placeholder: 'Empty for Amazon S3, or e.g. s3.us-west-004.backblazeb2.com', spellcheck: 'false' }),
        h('label', { for: 's3rg' }, 'Region'),
        h('input', { id: 's3rg', name: 'region', type: 'text', value: t.region || '', placeholder: 'e.g. eu-west-2 (R2: auto)', spellcheck: 'false' }),
        h('label', { for: 's3bk' }, 'Bucket'),
        h('input', { id: 's3bk', name: 'bucket', type: 'text', value: t.bucket || '', spellcheck: 'false', required: true }),
        h('label', { for: 's3px' }, 'Folder in the bucket (optional)'),
        h('input', { id: 's3px', name: 'prefix', type: 'text', value: t.prefix || '', placeholder: 'dnserv', spellcheck: 'false' }),
        h('label', { for: 's3ak' }, 'Access key ID'),
        h('input', { id: 's3ak', name: 'access_key', type: 'text', value: t.access_key || '', autocomplete: 'off', spellcheck: 'false', required: true }),
        h('label', { for: 's3sk' }, 'Secret access key'),
        h('input', { id: 's3sk', name: 'secret_key', type: 'password', autocomplete: 'off', placeholder: t.secret_set ? 'Saved. Leave empty to keep it.' : '' }),
        h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'path_style', checked: !!t.path_style }), ' Put the bucket in the path (needed by MinIO and some NAS apps)'),
        h('p', { class: 'muted small' }, 'Give the key permission to list, read, write and delete in this bucket only. The secret key is kept on your servers, never shown again, and isn’t included in backups.'),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Check and save'),
          h('button', { type: 'button', onclick: () => dl.close() }, 'Cancel'),
          bk.s3 ? turnOff(dl, t.bucket, () => api('PUT', '/backups/s3', { bucket: '' })) : null),
      ], async (f) => {
        await api('PUT', '/backups/s3', { endpoint: val(f, 'endpoint').trim(), region: val(f, 'region').trim(), bucket: val(f, 'bucket').trim(), prefix: val(f, 'prefix').trim(),
          access_key: val(f, 'access_key').trim(), secret_key: val(f, 'secret_key'), path_style: f.elements.path_style.checked });
        toast('Checked: DNServ can write, read and delete in ' + val(f, 'bucket').trim() + '. Saved.');
        dl.close();
      })]);
    dl.addEventListener('close', () => route());
  }

  function folderDialog() {
    let dl;
    dl = dialog('Mounted folder', [
      h('p', { class: 'muted small' }, 'Mount a folder from your NAS or another disk into the container (for example ', h('code', {}, '-v /mnt/nas/dnserv:/backups'), ') and enter its path inside the container.'),
      form({}, [
        h('label', { for: 'offsite' }, 'Folder inside the container'),
        h('input', { id: 'offsite', name: 'offsite', type: 'text', value: bk.offsite || '', placeholder: '/backups', spellcheck: 'false', required: true }),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save'),
          h('button', { type: 'button', onclick: () => dl.close() }, 'Cancel'),
          bk.offsite ? turnOff(dl, bk.offsite, () => api('PUT', '/backups/schedule', { every: bk.every, at: bk.at, keep: bk.keep, offsite: '' })) : null),
      ], async (f) => {
        await api('PUT', '/backups/schedule', { every: bk.every, at: bk.at, keep: bk.keep, offsite: val(f, 'offsite').trim() });
        toast('Saved');
        dl.close();
      })]);
    dl.addEventListener('close', () => route());
  }

  const restoreCard = h('details', { class: 'card' }, h('summary', {}, 'Restore from a backup file'),
    msg('warn', 'This replaces the accounts, settings, devices, groups and settings history on every node with the backup’s. The cluster’s nodes and the backup settings stay as they are.'),
    form({}, [
      h('label', { for: 'rf' }, 'Backup file'),
      h('input', { id: 'rf', name: 'file', type: 'file', accept: '.dnsbak', required: true }),
      h('label', { for: 'rpp' }, 'The passphrase it was made with'),
      h('input', { id: 'rpp', name: 'passphrase', type: 'password', autocomplete: 'off', required: true }),
      h('label', { for: 'rpw2' }, 'Your DNServ password'),
      h('input', { id: 'rpw2', name: 'password', type: 'password', autocomplete: 'current-password', required: true }),
      h('div', { class: 'actions' }, h('button', { class: 'primary danger-fill', type: 'submit' }, 'Restore')),
    ], async (f) => {
      if (!(await ask('Replace the accounts and settings with the backup’s?', 'Restore'))) return;
      const fd = new FormData();
      fd.append('file', f.elements.file.files[0]);
      fd.append('passphrase', val(f, 'passphrase'));
      fd.append('password', val(f, 'password'));
      const r = await apiForm('/backups/restore', fd);
      toast('Restored the backup made on ' + fmtTime(r.created) + (r.node ? ' by ' + r.node : ''));
      if (r.signed_out) { csrf = ''; ME = null; boot(); return; }
      try { ME = await api('GET', '/auth/me'); } catch (_) { /* boot handles it */ }
      route();
    }));

  // Moving in from AdGuard Home lives with restoring, as another way to
  // bring settings in.
  const importCard = isAdmin() ? h('div', { class: 'card' }, h('div', { class: 'row spread' },
    h('div', {}, h('h2', { class: 'm0' }, 'Moving from AdGuard Home or Pi-hole?'),
      h('p', { class: 'muted small m0' }, 'Bring across its blocklists, rules, local names, devices, groups and upstream servers.')),
    h('a', { href: '#/import' }, 'Import settings'))) : null;
  page(main, title, backupCard, history, restoreCard, importCard);
}

// setupRestore: first run from a backup file.
function setupRestore(code) {
  render(centered(
    h('h1', {}, 'Restore DNServ from a backup'),
    h('p', { class: 'muted' }, 'Use a backup file from this or another DNServ. Its accounts, settings, devices, groups and backup schedule come back as they were.'),
    form({}, [
      h('label', { for: 'sf' }, 'Backup file (.dnsbak)'),
      h('input', { id: 'sf', name: 'file', type: 'file', accept: '.dnsbak', required: true, autofocus: true }),
      h('label', { for: 'spp' }, 'Backup passphrase'),
      h('input', { id: 'spp', name: 'passphrase', type: 'password', autocomplete: 'off', required: true }),
      h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Restore'), h('button', { class: 'link', type: 'button', onclick: () => setupChoice(code) }, 'Back')),
    ], async (f) => {
      const fd = new FormData();
      fd.append('file', f.elements.file.files[0]);
      fd.append('passphrase', val(f, 'passphrase'));
      fd.append('code', code);
      const r = await apiForm('/setup/restore', fd);
      render(centered(
        h('h1', {}, 'DNServ is restored'),
        msg('ok', 'Everything from the backup made on ' + fmtTime(r.created) + ' is back.'),
        h('p', {}, 'Sign in with an account from the backup. If this server has a new address, update the DNS servers in your router.'),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'button', autofocus: true, onclick: boot }, 'Sign in'))));
    }),
  ));
}

// ---------- audit ----------

async function audit(main) {
  page(main, 'Audit log', h('p', { class: 'muted' }, 'Loading…'));
  let log;
  try { log = await api('GET', '/audit?limit=500'); } catch (e) { return page(main, 'Audit log', msg('err', e.message)); }
  const detail = (e) => {
    if (!e.before && !e.after) return null;
    return h('details', {}, h('summary', { class: 'small' }, 'Details'),
      h('pre', { class: 'mono small pre' },
        e.before ? 'Before: ' + JSON.stringify(e.before, null, 1) + '\n' : '', e.after ? 'After: ' + JSON.stringify(e.after, null, 1) : ''));
  };
  page(main, 'Audit log', h('p', { class: 'muted' }, 'Every change to users, tokens and settings, newest first.'),
    h('div', { class: 'card scroll' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'When'), h('th', {}, 'Who'), h('th', {}, 'What'))),
      h('tbody', {}, log.map(e => h('tr', {}, h('td', { class: 'nowrap' }, fmtTime(e.time)), h('td', {}, e.actor), h('td', {}, e.summary, detail(e))))))));
}

// ---------- account ----------

// showCodes puts fresh recovery codes in a dialog.
function showCodes(title, codes) {
  const text = 'DNServ recovery codes for ' + ME.user.username + ' on ' + location.hostname + '\n' +
    'Each code works once. Keep them somewhere safe.\n\n' + codes.join('\n') + '\n';
  const done = h('button', { class: 'primary', type: 'button', disabled: true, onclick: () => d.close() }, 'Done');
  const d = dialog(title, [
    h('p', { class: 'muted' }, 'Your old recovery codes no longer work. Each of these lets you sign in once if you lose your phone.'),
    h('div', { class: 'codes mono' }, codes.map(c => h('div', {}, c))),
    h('div', { class: 'actions' },
      h('button', { type: 'button', onclick: () => download('dnserv-recovery-codes.txt', text) }, 'Download'),
      h('button', { type: 'button', onclick: (ev) => navigator.clipboard.writeText(text).then(() => { ev.target.textContent = 'Copied'; }) }, 'Copy')),
    h('label', { class: 'inline' }, h('input', { type: 'checkbox', onchange: (ev) => { done.disabled = !ev.target.checked; } }), "I've saved these codes"),
    h('div', { class: 'actions' }, done)]);
  d.addEventListener('cancel', (ev) => { if (done.disabled) ev.preventDefault(); });
  d.addEventListener('close', async () => { try { ME = await api('GET', '/auth/me'); } catch (_) { /* keep */ } route(); });
}

function newRecovery() {
  const d = dialog('Make new recovery codes', form({}, [
    h('p', { class: 'muted' }, 'Your current recovery codes stop working.'),
    h('label', { for: 'rpw' }, 'Your password'),
    h('input', { id: 'rpw', name: 'password', type: 'password', autocomplete: 'current-password', required: true, autofocus: true }),
    h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Make new codes'), h('button', { type: 'button', onclick: () => d.close() }, 'Cancel')),
  ], async (f) => {
    const r = await api('POST', '/auth/recovery-codes', { password: val(f, 'password') });
    d.close();
    showCodes('Your new recovery codes', r.recovery_codes);
  }));
}

function newAuthenticator() {
  const body = h('div');
  const d = dialog('Move to a new phone or app', body);
  fill(body, form({}, [
    h('p', { class: 'muted' }, 'Your current app keeps working until the new one is confirmed.'),
    h('label', { for: 'apw' }, 'Your password'),
    h('input', { id: 'apw', name: 'password', type: 'password', autocomplete: 'current-password', required: true, autofocus: true }),
    h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Continue'), h('button', { type: 'button', onclick: () => d.close() }, 'Cancel')),
  ], async (f) => {
    const t = await api('POST', '/auth/authenticator/begin', { password: val(f, 'password') });
    fill(body,
      h('p', { class: 'muted' }, 'Scan this with the new app:'),
      t.qr_png ? h('img', { class: 'qr', src: t.qr_png, alt: 'QR code for your authenticator app' }) : null,
      h('details', {}, h('summary', { class: 'small' }, "Can't scan? Enter the key by hand"),
        h('p', { class: 'small' }, 'Account: ', h('b', {}, ME.user.username), ', key: ', h('code', {}, t.secret.match(/.{1,4}/g).join(' ')), ' (time-based, 6 digits).')),
      form({}, [
        h('label', { for: 'ncode' }, 'Code from the new app'),
        h('input', { id: 'ncode', name: 'code', class: 'code', type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 7, required: true }),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Switch to this app'), h('button', { type: 'button', onclick: () => d.close() }, 'Cancel')),
      ], async (f2) => {
        const r = await api('POST', '/auth/authenticator/confirm', { code: val(f2, 'code') });
        d.close();
        showCodes('New app is on. Save your new recovery codes', r.recovery_codes);
      }));
    const c = body.querySelector('#ncode');
    if (c) c.focus();
  }));
}

// addPasskey registers this device (or a phone or key) as a passkey.
function addPasskey() {
  const d = dialog('Add a passkey', form({}, [
    h('p', { class: 'muted' }, 'Next time, sign in with Face ID, Touch ID, Windows Hello, your device PIN, a phone or a security key instead of typing the 6-digit code.'),
    h('label', { for: 'pkname' }, 'Name'),
    h('input', { id: 'pkname', name: 'name', type: 'text', maxlength: 60, placeholder: 'e.g. MacBook, iPhone', required: true }),
    h('label', { for: 'pkpw' }, 'Your password'),
    h('input', { id: 'pkpw', name: 'password', type: 'password', autocomplete: 'current-password', required: true }),
    h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Continue'), h('button', { type: 'button', onclick: () => d.close() }, 'Cancel')),
  ], async (f) => {
    const b = await api('POST', '/auth/passkeys/begin', { password: val(f, 'password') });
    let cred;
    try { cred = await navigator.credentials.create({ publicKey: pkOptions(b.options) }); } catch (e) { throw pkError(e); }
    await api('POST', '/auth/passkeys/finish', { ticket: b.ticket, name: val(f, 'name').trim(), credential: pkJSON(cred) });
    ME = await api('GET', '/auth/me');
    d.close();
    toast('Passkey added for ' + b.domain + '. Add one on each of your other servers too.');
    route();
  }));
}

async function passkeysCard() {
  const card = h('div', { class: 'card' }, h('h2', {}, 'Passkeys'));
  let list = [];
  try { list = await api('GET', '/auth/passkeys'); } catch (e) { card.append(msg('err', e.message)); return card; }
  card.append(h('p', { class: 'muted' }, 'Sign in with Face ID, Touch ID, Windows Hello or your device PIN instead of the 6-digit code. Your authenticator app and recovery codes keep working as a backup.'));
  if (list.length) card.append(h('div', { class: 'scroll' }, h('table', {},
    h('thead', {}, h('tr', {}, h('th', {}, 'Name'), h('th', {}, 'Works on'), h('th', {}, 'Added'), h('th', {}, 'Last used'), h('th', {}))),
    h('tbody', {}, list.map(k => h('tr', {},
      h('td', {}, k.name, k.synced ? h('span', { class: 'muted small', title: 'Synced by iCloud Keychain, Google Password Manager, 1Password or similar, so it is on your other devices too' }, ' · synced') : null),
      h('td', { class: 'small' }, k.domain), h('td', {}, fmtTime(k.created_at)), h('td', {}, k.last_used ? fmtTime(k.last_used) : 'never'),
      h('td', { class: 'nowrap' },
        h('button', { class: 'link', onclick: () => {
          const d = dialog('Rename passkey', form({}, [
            h('input', { name: 'name', type: 'text', maxlength: 60, value: k.name, required: true, autofocus: true, 'aria-label': 'Name' }),
            h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save'), h('button', { type: 'button', onclick: () => d.close() }, 'Cancel')),
          ], async (f) => { await api('PATCH', '/auth/passkeys/' + k.id, { name: val(f, 'name').trim() }); d.close(); route(); }));
        } }, 'Rename'), ' ',
        h('button', { class: 'link danger', onclick: async () => {
          if (!(await ask('Remove the passkey "' + k.name + '"? It stops working for signing in to DNServ.', 'Remove', true))) return;
          try { await api('DELETE', '/auth/passkeys/' + k.id); ME = await api('GET', '/auth/me'); route(); } catch (e) { toast(e.message, 'err'); }
        } }, 'Remove'))))))));
  card.append(passkeysWork()
    ? h('div', { class: 'actions' }, h('button', { type: 'button', onclick: () => addPasskey() }, 'Add a passkey'))
    : msg('warn', passkeyWhyNot()));
  return card;
}

async function account(main) {
  page(main, 'Your account', h('p', { class: 'muted' }, 'Loading…'));
  let sessions = [], tokens = [], pkCard = null;
  try {
    [sessions, tokens, pkCard] = await Promise.all([api('GET', '/auth/sessions'), api('GET', '/tokens'), passkeysCard()]);
  } catch (e) { return page(main, 'Your account', msg('err', e.message)); }
  sessions = sessions || [];
  tokens = (tokens || []).filter(t => t.user_id === ME.user.id);

  const tokenOut = h('div');
  const myPerms = (ME.perms || []).filter(p => PERMS[p]);
  page(main, 'Your account',
    h('div', { class: 'card' }, h('h2', {}, 'Change password'),
      form({}, [
        h('label', { for: 'cur' }, 'Current password'),
        h('input', { id: 'cur', name: 'current', type: 'password', autocomplete: 'current-password', required: true }),
        h('label', { for: 'new' }, 'New password'),
        h('input', { id: 'new', name: 'new', type: 'password', autocomplete: 'new-password', minlength: 12, required: true }),
        h('p', { class: 'muted small' }, 'Your other sessions are signed out.'),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Change password')),
      ], async (f) => {
        await api('POST', '/auth/password', { current: val(f, 'current'), new: val(f, 'new') });
        f.reset();
        return 'Password changed.';
      })),

    h('div', { class: 'card' }, h('h2', {}, 'Two-factor sign-in'),
      h('p', { class: 'muted' }, 'You have ', h('b', {}, String(ME.user.recovery_codes_left !== undefined ? ME.user.recovery_codes_left : '?')), ' unused recovery codes.'),
      h('div', { class: 'actions' },
        h('button', { type: 'button', onclick: () => newAuthenticator() }, 'Move to a new phone or app'),
        h('button', { type: 'button', onclick: () => newRecovery() }, 'Make new recovery codes'))),

    pkCard,

    h('div', { class: 'card' }, h('h2', {}, 'Signed-in sessions'),
      h('p', { class: 'muted' }, 'Browsers signed in to this server. Each server keeps its own list; ', h('b', {}, 'Sign out everywhere else'), ' ends every other session on every server.'),
      h('div', { class: 'actions' }, h('button', { type: 'button', onclick: async () => {
        if (!(await ask('Sign out every other browser, on every server? This one stays signed in. API tokens keep working.', 'Sign out everywhere else'))) return;
        try { await api('POST', '/auth/sessions/sign-out-others'); toast('Signed out everywhere else.'); route(); } catch (e) { toast(e.message, 'err'); }
      } }, 'Sign out everywhere else')),
      h('div', { class: 'scroll' }, h('table', {},
        h('thead', {}, h('tr', {}, h('th', {}, 'Device'), h('th', {}, 'IP'), h('th', {}, 'Signed in'), h('th', {}, 'Last used'), h('th', {}))),
        h('tbody', {}, sessions.filter(x => x.stage === 'full').map(x => h('tr', {},
          h('td', { title: x.user_agent || '' }, deviceName(x.user_agent)), h('td', {}, x.ip), h('td', {}, fmtTime(x.created)), h('td', {}, fmtTime(x.last_seen)),
          h('td', {}, x.id === ME.session_id ? h('span', { class: 'badge' }, 'this one')
            : h('button', { class: 'link danger', onclick: async () => { try { await api('DELETE', '/auth/sessions/' + x.id); route(); } catch (e) { toast(e.message, 'err'); } } }, 'Sign out')))))))),

    h('div', { class: 'card' }, h('h2', {}, 'API tokens'),
      h('p', { class: 'muted' }, 'For scripts and home automation. Send as ', h('code', {}, 'Authorization: Bearer <token>'), '. A token can do only what you pick, and never more than your own account.'),
      tokens.length ? h('div', { class: 'scroll' }, h('table', {},
        h('thead', {}, h('tr', {}, h('th', {}, 'Name'), h('th', {}, 'Can'), h('th', {}, 'Created'), h('th', {}, 'Expires'), h('th', {}, 'Last used'), h('th', {}))),
        h('tbody', {}, tokens.map(t => h('tr', {}, h('td', {}, t.name), h('td', { class: 'small' }, (t.perms || []).map(p => PERMS[p] || p).join(', ')), h('td', {}, fmtTime(t.created_at)), h('td', {}, t.expires_at ? fmtTime(t.expires_at) : 'never'),
          h('td', { title: t.last_used ? 'Recorded every few minutes while the token is in use' : null }, t.last_used ? [fmtTime(t.last_used), t.last_addr ? h('span', { class: 'muted small' }, ' from ' + t.last_addr) : null] : 'never'),
          h('td', { class: 'nowrap' }, h('button', { class: 'link', onclick: () => editToken(t, myPerms) }, 'Edit'), ' ', h('button', { class: 'link danger', onclick: async () => { if (!(await ask('Revoke the token "' + t.name + '"? Anything using it stops working.', 'Revoke'))) return; try { await api('DELETE', '/tokens/' + t.id); route(); } catch (e) { toast(e.message, 'err'); } } }, 'Revoke'))))))) : null,
      h('h3', {}, 'New token'),
      form({}, [
        h('div', { class: 'row' },
          h('input', { name: 'name', type: 'text', placeholder: 'Name, e.g. Home Assistant', required: true, 'aria-label': 'Token name' }),
          h('select', { name: 'days', 'aria-label': 'Expires' }, h('option', { value: '0' }, 'Never expires'), h('option', { value: '30' }, '30 days'), h('option', { value: '90' }, '90 days'), h('option', { value: '365' }, '1 year'))),
        h('div', { class: 'perms mt-s' }, myPerms.map(p => h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'perm', value: p, checked: p === 'dashboard.view' }), PERMS[p]))),
        h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Create token')),
        tokenOut,
      ], async (f) => {
        const perms = [...f.querySelectorAll('input[name=perm]:checked')].map(i => i.value);
        const r = await api('POST', '/tokens', { name: val(f, 'name').trim(), perms, expires_days: Number(val(f, 'days')) });
        tokenOut.replaceChildren(msg('warn', "Copy this token now. It won't be shown again."), h('p', {}, h('code', {}, r.token)),
          h('button', { type: 'button', onclick: () => navigator.clipboard.writeText(r.token) }, 'Copy'), ' ',
          h('button', { type: 'button', onclick: () => route() }, 'Done'));
      })),
  );
}
