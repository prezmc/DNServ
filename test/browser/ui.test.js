// Browser tests: a real DNServ node, driven through its web dashboard in
// Chromium the way a person would use it, with DNS lookups sent to the
// node to check that what the dashboard says is what DNS does.
//
//   go build -o dnserv-browser-test ./cmd/dnserv
//   cd test/browser && npm ci && npx playwright install chromium
//   node --test
//
// See docs/testing.md.
'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');
const { startNode, authenticator } = require('./node');
const { lookup } = require('./dns');
const { fakeIdP } = require('./idp');

const USER = 'admin', PASS = 'correct horse battery staple';
const SHOTS = process.env.BROWSER_SHOTS; // folder for failure screenshots

let node, browser, context, page, otp;
const problems = []; // page errors and failed API calls

before(async () => {
  node = await startNode();
  browser = await chromium.launch();
  context = await browser.newContext({ viewport: { width: 1280, height: 900 }, acceptDownloads: true });
  page = await context.newPage();
  page.setDefaultTimeout(10000);
  page.on('pageerror', e => problems.push('page error: ' + e.message));
  page.on('console', m => { if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) problems.push('console: ' + m.text()); });
  page.on('response', r => {
    if (r.url().includes('/api/') && r.status() >= 500) problems.push(r.status() + ' ' + r.request().method() + ' ' + r.url());
  });
});

after(async () => {
  if (browser) await browser.close();
  if (node) await node.stop();
});

// step wraps a test: on failure it saves a screenshot, and every step
// fails if the page logged an error or an API call failed.
function step(name, fn) {
  test(name, async () => {
    problems.length = 0;
    try {
      await fn();
      assert.deepEqual(problems, [], 'the page reported problems');
    } catch (e) {
      if (SHOTS) {
        fs.mkdirSync(SHOTS, { recursive: true });
        await page.screenshot({ path: path.join(SHOTS, name.replace(/[^a-z0-9]+/gi, '-') + '.png'), fullPage: true }).catch(() => {});
      }
      throw e;
    }
  });
}

// go opens a page afresh (a hash change alone keeps open dialogs).
const go = async (hash) => { await page.goto('about:blank'); await page.goto(node.url + '#/' + hash); await page.waitForLoadState('networkidle'); };
const heading = (text) => page.getByRole('heading', { name: text, exact: true }).first();
const toastSays = (text) => page.locator('#toasts').getByText(text).first().waitFor();
const until = async (what, fn, ms = 15000) => {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn().catch(() => false);
    if (v) return v;
    if (Date.now() > end) throw new Error('timed out waiting for ' + what);
    await new Promise(r => setTimeout(r, 300));
  }
};
// api calls the node's API from the signed-in page, for checks.
const api = (method, p, body) => page.evaluate(async ([method, p, body]) => {
  const r = await fetch('/api/v1' + p, { method, headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': typeof csrf === 'undefined' ? '' : csrf }, body: body ? JSON.stringify(body) : undefined });
  const t = await r.text();
  if (!r.ok) throw new Error(r.status + ' ' + t);
  return t ? JSON.parse(t) : null;
}, [method, p, body]);

step('setup wizard creates the admin with an authenticator', async () => {
  await page.goto(node.url);
  await page.fill('#code', await node.setupCode());
  await page.click('button[type=submit]');
  await page.getByText(/Yes, set up a new/).click();
  await page.fill('#password', PASS);
  await page.fill('#confirm', PASS);
  await page.click('button[type=submit]');
  // The authenticator step: read the key the page shows for typing in.
  await page.locator('details summary').click();
  const key = (await page.locator('details code').innerText()).replace(/\s+/g, '');
  otp = authenticator(key);
  await page.fill('#code', await otp.next());
  await page.click('button[type=submit]');
  // Recovery codes must be acknowledged.
  await page.locator('input[type=checkbox]').check();
  await page.getByRole('button', { name: 'Continue' }).click();
  // The usage summary question: on by default, "Send" already picked.
  await page.getByRole('heading', { name: 'Help improve DNServ' }).waitFor();
  assert.equal(await page.locator('input[name=usage]').count(), 2);
  assert.equal(await page.locator('input[name=usage]:checked').getAttribute('value'), 'yes');
  await page.getByRole('button', { name: 'Skip' }).click();
  await page.getByRole('button', { name: 'Open the dashboard' }).click();
  await heading('Dashboard').waitFor();
});

step('weekly usage summary is on by default and easy to turn off', async () => {
  let u = await api('GET', '/usage');
  assert.equal(u.choice, 'yes');
  assert.ok(u.default && u.starts_at, 'default yes waits a day');
  await go('general');
  const card = page.locator('.card', { has: page.getByRole('heading', { name: 'Weekly usage summary' }) });
  await card.getByText('On by default').waitFor();
  await card.getByText('See exactly what would be sent').click();
  await card.locator('pre').filter({ hasText: '"schema"' }).waitFor();
  await card.getByRole('button', { name: 'Turn off' }).click();
  await card.getByText('Off', { exact: true }).waitFor();
  await card.getByRole('button', { name: 'Send a weekly summary' }).click();
  await card.getByText('On', { exact: true }).waitFor();
  u = await api('GET', '/usage');
  assert.equal(u.choice, 'yes');
  await card.getByRole('button', { name: 'Turn off' }).click();
  await card.getByText('Off', { exact: true }).waitFor();
});

step('DNS answers through the fake upstream', async () => {
  const r = await lookup(node.dnsPort, 'www.example.test');
  assert.equal(r.rcode, 'NOERROR');
  assert.deepEqual(r.a, ['203.0.113.7']);
  assert.ok(node.upstream.seen.includes('www.example.test'));
  // Asked again, it comes from the cache: the upstream sees it once.
  await lookup(node.dnsPort, 'www.example.test');
  assert.equal(node.upstream.seen.filter(n => n === 'www.example.test').length, 1);
});

step('every page opens without errors', async () => {
  const pages = [['', 'Dashboard'], ['devices', 'Devices & groups'], ['analytics', 'Analytics'], ['performance', 'Performance'], ['traffic', 'Traffic map'], ['security', 'Security'], ['reports', 'Device reports'], ['queries', 'Query log'],
    ['blocklists', 'Blocklists'], ['services', 'Blocked services'], ['rules', 'Custom rules'], ['upstream', 'Upstream & cache'], ['risk', 'Risk scoring'], ['general', 'General'],
    ['names', 'Local names'], ['settings', 'Settings'], ['users', 'Users'], ['cluster', 'Servers'], ['backups', 'Backups & restore'], ['updates', 'Updates'],
    ['import', 'Import settings'], ['audit', 'Audit log'], ['account', 'Your account']];
  for (const [hash, title] of pages) {
    await go(hash);
    await heading(title).waitFor();
    assert.equal(await page.locator('.msg.err').count(), 0, title + ' shows an error');
  }
  // The menu links to each page shown, under its group headings.
  const links = await page.locator('nav a[href^="#/"]').count();
  assert.ok(links >= 10, 'menu has ' + links + ' links');
  assert.deepEqual(await page.locator('nav .nav-group').allInnerTexts().then(t => t.map(x => x.trim().toLowerCase())), ['activity', 'filtering', 'network', 'system']);
  // A settings page shows only its own cards, and a link can open it at one.
  await go('blocklists');
  await heading(/^Filtering/).waitFor();
  assert.equal(await page.getByRole('heading', { name: 'Weekly usage summary' }).count(), 0, 'Blocklists shows only its cards');
  await go('upstream?card=cache');
  await page.locator('#card-cache.flash').waitFor();
  // The name block opens Your account.
  await page.locator('nav a.who').click();
  await heading('Your account').waitFor();
});

step('the DNSSEC check is offered in forward mode only', async () => {
  await go('upstream');
  const box = page.getByLabel('Check DNSSEC signatures here too');
  await box.waitFor();
  assert.equal(await box.isChecked(), false, 'off by default');
  await page.locator('input[name=mode][value=recursive]').check();
  await box.waitFor({ state: 'hidden' });
  await page.locator('input[name=mode][value=forward]').check();
  await box.waitFor();
});

step('block a domain from the dashboard, then remove the rule', async () => {
  await go('');
  const card = page.locator('.d-check');
  await card.locator('input[name=domain]').fill('ads.blockme.test');
  await card.getByRole('button', { name: 'Block', exact: true }).click();
  await card.getByText('Blocked ads.blockme.test.').waitFor();
  // Rules apply at once, to the domain and its subdomains.
  const r = await until('the block', async () => { const x = await lookup(node.dnsPort, 'x.ads.blockme.test'); return x.a[0] === '0.0.0.0' && x; });
  assert.deepEqual(r.a, ['0.0.0.0']);
  await card.locator('input[name=domain]').fill('ads.blockme.test');
  await card.getByRole('button', { name: 'Check' }).click();
  await card.getByText(/is blocked/).waitFor();
  await card.locator('input[name=domain]').fill('ads.blockme.test');
  await card.getByRole('button', { name: 'Remove rule' }).click();
  await card.getByText(/Removed your rule/).waitFor();
  await until('the rule to go', async () => (await lookup(node.dnsPort, 'y.ads.blockme.test')).a[0] === '203.0.113.7');
});

step('the menu search finds a device and checks, blocks and allows a domain', async () => {
  await go('');
  const box = page.locator('nav .nav-search input');
  await box.fill('127.0.0.1');
  await box.press('Enter');
  const dlg = page.locator('dialog[open]');
  await dlg.getByRole('button', { name: 'Lookups', exact: true }).click();
  await heading('Query log').waitFor();
  assert.match(page.url(), /#\/queries\?client=/);
  await box.fill('ads.searchme.test');
  await box.press('Enter');
  await dlg.getByText(/is not blocked/).waitFor();
  await dlg.getByRole('button', { name: 'Block', exact: true }).click();
  await dlg.getByText(/is blocked/).waitFor();
  await until('the block', async () => (await lookup(node.dnsPort, 'x.ads.searchme.test')).a[0] === '0.0.0.0');
  await dlg.getByRole('button', { name: 'Remove rule' }).click();
  await dlg.getByText(/is not blocked/).waitFor();
  // The X in the title row closes it too (long dialogs scroll past the
  // Close button at the bottom).
  await dlg.locator('.dlg-head').getByRole('button', { name: 'Close' }).click();
  await dlg.waitFor({ state: 'detached' });
});

step('a blocklist added in Settings downloads and blocks', async () => {
  await go('blocklists');
  const editor = page.locator('[data-list=lists]');
  await editor.getByRole('button', { name: 'Add list' }).click();
  const row = editor.locator('tbody tr').last();
  await row.locator('[data-f=name]').fill('Browser test list');
  await row.locator('[data-f=url]').fill(node.listURL);
  await editor.locator('xpath=ancestor::form').getByRole('button', { name: 'Save' }).click();
  await until('the list to load', async () => {
    const st = await api('GET', '/status');
    const l = (st.filter && st.filter.lists || []).find(x => x.name === 'Browser test list');
    return l && l.rules === 2;
  }, 30000);
  assert.deepEqual((await lookup(node.dnsPort, 'ads.listed.test')).a, ['0.0.0.0']);
  // The Lists card says when the list's owner last changed it, from the
  // list's own header.
  await go('');
  const lists = page.locator('.card', { has: page.getByRole('heading', { name: 'Lists', exact: true }) });
  await lists.getByText('Browser test list').waitFor();
  const changed = await lists.locator('tr', { hasText: 'Browser test list' }).getAttribute('title').catch(() => null);
  const cell = await lists.locator('tr', { hasText: 'Browser test list' }).innerText();
  assert.match(cell + ' ' + (changed || ''), /ago|2026/, 'last changed shown');
});

step('the protection level can be changed after setup', async () => {
  await go('blocklists');
  const urls = () => page.locator('[data-list=lists] [data-f=url]').evaluateAll(els => els.map(e => e.value));
  await page.locator('input[name=level][value=light]').check();
  assert.ok((await urls()).some(u => u.endsWith('/light.txt')), 'Light adds its list');
  await page.locator('input[name=level][value=pro]').check();
  const now = await urls();
  assert.ok(now.some(u => u.endsWith('/pro.txt')) && !now.some(u => u.endsWith('/light.txt')), 'one level at a time');
  await page.locator('input[name=level][value=off]').check();
  assert.ok(!(await urls()).some(u => /\/(light|multi|pro)\.txt$/.test(u)), 'None removes it');
  assert.ok((await urls()).includes(node.listURL), 'other lists stay');
});

step('a category explains where its lists come from', async () => {
  await go('blocklists');
  const card = page.locator('.bundle').filter({ hasText: 'Smart TV tracking' });
  const tick = card.locator('input[data-bundle=smarttv]');
  const was = await tick.isChecked();
  await card.getByRole('button', { name: /Where the Smart TV tracking lists come from/ }).click();
  const d = page.locator('dialog[open]');
  await d.getByRole('heading', { name: /Smart TV tracking: where the lists come from/ }).waitFor();
  assert.equal(await d.locator('.bundle-src li').count(), 5, 'one entry per list');
  assert.ok(await d.getByRole('link', { name: 'The list' }).evaluateAll(as => as.some(a => a.href.endsWith('/Perflyst/PiHoleBlocklist/master/SmartTV.txt'))), 'links the current Perflyst list');
  if (process.env.SHOT_DIR) await page.screenshot({ path: path.join(process.env.SHOT_DIR, 'bundle-info.png') });
  await d.getByRole('button', { name: 'Close' }).last().click();
  assert.equal(await tick.isChecked(), was, 'the info button does not tick the category');
});

step('local names answer on DNS', async () => {
  await go('names');
  await page.fill('#rn', 'nas.home');
  await page.fill('#rv', '192.168.50.20');
  await page.getByRole('button', { name: 'Add', exact: true }).click();
  await toastSays('nas.home now points to 192.168.50.20');
  await page.getByRole('cell', { name: 'nas.home' }).waitFor();
  const r = await until('the name', async () => { const x = await lookup(node.dnsPort, 'nas.home'); return x.a.length && x; });
  assert.deepEqual(r.a, ['192.168.50.20']);
  assert.ok(!node.upstream.seen.includes('nas.home'), 'local names never go upstream');
});

step('queries can be sent to a syslog server', async () => {
  const dgram = require('node:dgram');
  const sock = dgram.createSocket('udp4');
  const got = [];
  sock.on('message', m => got.push(m.toString()));
  await new Promise(r => sock.bind(0, '127.0.0.1', r));
  try {
    await go('general');
    const card = page.locator('.card', { has: page.getByRole('heading', { name: 'Send queries to your log system' }) });
    await card.locator('#xsys').fill('127.0.0.1:' + sock.address().port);
    await card.getByRole('button', { name: 'Send a test' }).click();
    await card.getByText('Sent. Look for test.dnserv.invalid').waitFor();
    await card.getByRole('button', { name: 'Save', exact: true }).click();
    await toastSays('Saved');
    await lookup(node.dnsPort, 'exported.example');
    await until('the exported query', async () => got.some(l => l.includes('"name":"exported.example"')));
    assert.ok(got.some(l => l.includes('test.dnserv.invalid')), 'the test message arrived');
    await go('general');
    await page.locator('.card', { has: page.getByRole('heading', { name: 'Send queries to your log system' }) }).getByRole('button', { name: 'Turn off' }).click();
    await toastSays('Query export turned off');
  } finally {
    sock.close();
  }
});

step('a domain sent to its own DNS servers answers from them', async () => {
  // .corp normally stays on the network (not found without a router).
  assert.equal((await lookup(node.dnsPort, 'wiki.corp')).a.length, 0);
  await go('names');
  const card = page.locator('#card-forward');
  await card.locator('#fzd').fill('corp');
  await card.locator('#fzs').fill('127.0.0.1:' + node.upstream.port);
  await card.getByRole('button', { name: 'Add domain' }).click();
  await toastSays('corp now goes to');
  await page.locator('#card-forward').getByRole('cell', { name: 'corp', exact: true }).waitFor();
  await until('the forwarded name', async () => (await lookup(node.dnsPort, 'wiki.corp')).a.length > 0);
  assert.ok(node.upstream.seen.includes('wiki.corp'), 'the forwarded server was asked');
  const s = await api('GET', '/settings');
  assert.deepEqual(s.effective.DNS.ForwardZones[0].servers, ['udp://127.0.0.1:' + node.upstream.port]);
});

step('pause filtering lets blocked names through, and resume undoes it', async () => {
  await go('');
  await page.getByRole('button', { name: 'Pause filtering' }).click();
  await page.getByRole('dialog').getByRole('button', { name: '5 minutes', exact: true }).click();
  await toastSays('Filtering paused');
  await until('the pause', async () => (await lookup(node.dnsPort, 'tracker.listed.test')).a[0] === '203.0.113.7');
  await page.locator('.d-pause').getByRole('button', { name: /back on/ }).first().click();
  await until('filtering back on', async () => (await lookup(node.dnsPort, 'tracker.listed.test')).a[0] === '0.0.0.0');
});

step('block a top-level domain, and see which country answers point to', async () => {
  // Endings block like services: .zip from the "often abused" set.
  await go('services');
  await page.locator('[data-service="tld:zip"]').check();
  await page.locator('.card', { has: heading('Blocked services and safe search') }).getByRole('button', { name: 'Save' }).click();
  await until('.zip blocked', async () => (await lookup(node.dnsPort, 'prize.zip')).a[0] === '0.0.0.0');
  assert.equal((await lookup(node.dnsPort, 'zip.example.com')).a[0], '203.0.113.7', 'only names ending in .zip');

  // Location data: a saved copy is used as is (the test has no internet),
  // with the fake upstream's answer address in the Netherlands.
  const zlib = require('node:zlib');
  const dir = path.join(node.dir, 'data', 'geo');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'dbip-country-lite.csv.gz'), zlib.gzipSync('1.0.0.0,1.0.0.255,AU\n203.0.113.0,203.0.113.255,NL\n'));
  await go('risk');
  const card = page.locator('.card', { has: page.getByRole('heading', { name: /^Location data/ }) });
  await card.locator('input[name=geo]').check();
  await card.locator('#flagcc').fill('nl');
  await card.getByText('Netherlands').waitFor();
  await card.getByRole('button', { name: 'Save' }).click();
  await until('location data loaded', async () => { const r = await api('GET', '/analytics/intel'); return r.geo && r.geo.loaded; });
  await lookup(node.dnsPort, 'shop.example.nl');
  await until('the country noted', async () => {
    const r = await api('GET', '/analytics/top?by=countries&range=1h');
    return r.rows.some(x => x.key === 'NL');
  });
  await go('analytics');
  const where = page.locator('.card', { has: heading('Where answers point') });
  await where.getByRole('button', { name: /Netherlands/ }).click();
  // Every name the fake upstream answered points to the Netherlands, so
  // the busiest are listed; any domain row will do.
  await page.getByRole('dialog').locator('button.link.mono').first().waitFor();
  await go('queries?country=NL');
  await page.locator('table').getByText('shop.example.nl').first().waitFor();
  assert.equal(await page.locator('select[name=country]').inputValue(), 'NL');
  const q = await api('GET', '/analytics/queries?country=NL&search=shop.example.nl');
  assert.ok(q.queries.length && q.queries[0].country === 'NL', 'entries carry their country');
  assert.ok(q.risk['shop.example.nl'] && q.risk['shop.example.nl'].score >= 40, 'a marked country raises the risk');
  // Turning it off forgets the countries.
  await go('risk');
  await page.locator('.card', { has: page.getByRole('heading', { name: /^Location data/ }) }).locator('input[name=geo]').uncheck();
  await page.locator('.card', { has: page.getByRole('heading', { name: /^Location data/ }) }).getByRole('button', { name: 'Save' }).click();
  await until('countries cleared', async () => (await api('GET', '/analytics/top?by=countries&range=1h')).rows.length === 0);
});

step('the query log finds lookups and exports CSV', async () => {
  await go('queries');
  await page.getByRole('combobox', { name: 'Search domains' }).fill('ads.listed.test');
  await page.keyboard.press('Enter');
  await page.locator('table').getByText('ads.listed.test').first().waitFor();
  const [dl] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Export CSV' }).click()]);
  const csv = fs.readFileSync(await dl.path(), 'utf8');
  assert.match(csv.split('\n')[0], /^time,server,client/);
  assert.match(csv, /ads\.listed\.test/);
});

step('the query log pauses, holds while read, and counts new queries', async () => {
  await go('queries');
  const pill = page.locator('.ql-live');
  await until('live', async () => (await pill.innerText()) === 'Live');
  // Hovering the list holds it, and new lookups are counted, not shown.
  await page.locator('.ql-card tbody tr').first().hover();
  await until('held', async () => /Held/.test(await pill.innerText()));
  await lookup(node.dnsPort, 'held-' + Date.now() + '.example.test');
  const newPill = page.getByRole('button', { name: /new quer/ });
  await newPill.waitFor({ timeout: 15000 });
  assert.match(await newPill.innerText(), /^\d+\+? new quer/);
  await newPill.click();
  await page.locator('.ql-card').getByText(/^held-/).first().waitFor();
  assert.equal(await newPill.isVisible(), false);
  // Pause stops updates until Resume, even with the mouse away.
  await page.mouse.move(5, 5);
  await page.getByRole('button', { name: 'Pause' }).click();
  assert.equal(await pill.innerText(), 'Paused');
  const name = 'paused-' + Date.now() + '.example.test';
  await lookup(node.dnsPort, name);
  await newPill.waitFor({ timeout: 15000 });
  assert.equal(await page.locator('.ql-card').getByText(name).count(), 0);
  await page.getByRole('button', { name: 'Resume' }).click();
  await page.locator('.ql-card').getByText(name).first().waitFor();
});

step('dashboard shows the lookups', async () => {
  await go('');
  const tiles = page.locator('.d-tiles');
  await tiles.getByText('Queries').first().waitFor();
  const q = await tiles.locator('.tile').first().innerText();
  assert.match(q, /[1-9]/, 'queries tile counts lookups: ' + q);
  await page.locator('.d-chart svg.chart').waitFor();
  await page.locator('.d-flow svg.flow').waitFor();
  // Picking a device redraws the map with only its lookups, and opens
  // its profile; All devices goes back.
  await page.locator('.d-flow .flow-node').first().click();
  await page.locator('.flow-focus').getByText(/Showing only/).waitFor();
  await page.locator('.dev-profile').getByText(/Profile:/).waitFor();
  const devices = await page.locator('.d-flow .flow-node').evaluateAll(ns => ns.filter(n => n.querySelector('text') && n.getBoundingClientRect().left < 300).length);
  assert.equal(devices, 1, 'one device on the map');
  await page.getByRole('button', { name: 'All devices' }).click();
  await until('the full map', async () => (await page.locator('.flow-focus').count()) === 0);
  // Back on all devices, the card is as tall as what it shows: the
  // device's profile is gone, so no gap is left below the map.
  const fit = await page.locator('.d-flow').evaluate(c => {
    const kids = [...c.children].map(k => k.getBoundingClientRect().bottom);
    return { gap: Math.round(c.getBoundingClientRect().bottom - Math.max(...kids)), min: c.style.minHeight };
  });
  assert.ok(fit.gap < 40, 'no gap under the map after All devices: ' + JSON.stringify(fit));
});

// The dashboard redraws itself every 5 seconds (charts and lists every
// minute). This one runs in its own browser context with a fake clock, so
// a minute of refreshes takes a moment, and watches the cards' places:
// the card being read must not move, and no card in view may shrink, on
// refreshes or on a reload. Layout shifts are counted too, the way
// Chromium scores them for Core Web Vitals.
step('dashboard cards stay put across refreshes and a reload', async () => {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, storageState: await context.storageState() });
  try {
    await ctx.addInitScript(() => {
      window.__shift = 0;
      new PerformanceObserver(l => { for (const e of l.getEntries()) if (!e.hadRecentInput) window.__shift += e.value; }).observe({ type: 'layout-shift', buffered: true });
    });
    const p = await ctx.newPage();
    p.setDefaultTimeout(10000);
    p.on('pageerror', e => problems.push('page error: ' + e.message));
    await p.clock.install();
    const ready = async () => {
      await p.locator('.d-chart svg.chart').waitFor();
      await p.locator('.d-flow svg.flow').waitFor();
      await p.waitForFunction(() => document.querySelector('.dash') && document.querySelector('.dash').__ready && !document.querySelector('.dash .skel'));
    };
    // places: every card's top and height on screen, by name.
    const places = () => p.evaluate(() => Object.fromEntries([...document.querySelectorAll('.dash > *, .dash > div:not(.card) > *')]
      .map(el => [[...el.classList].find(c => c.startsWith('d-')), el.getBoundingClientRect()])
      .filter(([k, r]) => k && r.height && !/^d-(pause|arrange|ver)$/.test(k))
      .map(([k, r]) => [k, { top: Math.round(r.top), height: Math.round(r.height), bottom: Math.round(r.bottom) }])));
    await p.goto(node.url + '#/');
    await ready();
    // Read the domain check card, low on the page, with the pointer on it.
    await p.evaluate(() => { const c = document.querySelector('.dash .d-check'); window.scrollBy(0, c.getBoundingClientRect().top - 300); });
    const box = await p.locator('.dash .d-check').boundingBox();
    await p.mouse.move(box.x + 20, box.y + 20);
    const before = await places();
    const y0 = await p.evaluate(() => scrollY);
    assert.ok(y0 > 0, 'the page scrolled down');
    await p.evaluate(() => { window.__shift = 0; });
    // New lookups change the counts and lists; then a minute of refreshes.
    for (let i = 0; i < 4; i++) await lookup(node.dnsPort, 'steady' + i + '.example.test');
    await p.clock.runFor(61000);
    await p.waitForTimeout(1500); // let the refreshes' requests finish
    await p.clock.runFor(5000);
    await p.waitForTimeout(800);
    const after = await places();
    assert.ok(Math.abs(after['d-check'].top - before['d-check'].top) <= 1, 'the card being read stayed put: ' + before['d-check'].top + ' → ' + after['d-check'].top);
    for (const [k, b] of Object.entries(before)) {
      const a = after[k];
      if (!a || b.bottom < 0 || b.top > 800) continue;
      assert.ok(a.height >= b.height - 1, k + ' shrank while in view: ' + b.height + ' → ' + a.height);
    }
    const shift = await p.evaluate(() => window.__shift);
    assert.ok(shift < 0.02, 'layout shift during refreshes: ' + shift);
    // A reload opens at the same place, with the cards where they were.
    const held = await places();
    await p.reload();
    await ready();
    await p.waitForTimeout(300);
    const y1 = await p.evaluate(() => scrollY);
    // Not always to the pixel: cards held taller while in view come back at
    // their natural height, and the page scrolls to make up for it.
    assert.ok(Math.abs(y1 - y0) <= 200, 'reload keeps the scroll position: ' + y0 + ' → ' + y1);
    const again = await places();
    assert.ok(Math.abs(again['d-check'].top - held['d-check'].top) <= 4, 'after a reload the card is where it was: ' + held['d-check'].top + ' → ' + again['d-check'].top);
    const shift2 = await p.evaluate(() => window.__shift);
    assert.ok(shift2 < 0.05, 'layout shift during the reload: ' + shift2);
  } finally {
    await ctx.close();
  }
});

step('the traffic map finds any device, not just the busiest', async () => {
  // Twelve more devices: more than the map has room for, so the quietest
  // one is folded into Other devices and can only be found by search.
  for (let i = 2; i <= 13; i++) {
    for (let j = 0; j < 16 - i; j++) await lookup(node.dnsPort, 'd' + i + '-' + j + '.example.test', 3000, '127.0.0.' + i);
  }
  await go('devices');
  await page.getByRole('link', { name: 'Traffic map' }).first().waitFor();
  await go('traffic');
  await heading('Traffic map').waitFor();
  await until('the quiet device folded away', async () => {
    await go('traffic');
    return (await page.locator('.flow-node').getByText(/Other devices/).count()) > 0;
  });
  const search = page.getByRole('combobox', { name: 'Show one device' });
  await search.click();
  await search.fill('127.0.0.13');
  await page.getByRole('option', { name: /127\.0\.0\.13/ }).click();
  await page.locator('.flow-focus').getByText(/Showing only/).waitFor();
  assert.match(page.url(), /#\/traffic\?device=127\.0\.0\.13/, 'the address follows the device');
  await until('only that device on the map', async () => (await page.locator('.flow-node text').first().textContent()) === '127.0.0.13');
  await page.locator('.dev-profile').getByText(/Profile:/).waitFor();
  // A link straight to a device opens its map.
  await go('traffic?device=127.0.0.12');
  await page.locator('.flow-focus').getByText(/Showing only/).waitFor();
  await page.getByRole('button', { name: 'All devices' }).click();
  await until('the full map', async () => (await page.locator('.flow-focus').count()) === 0);
});

step('the devices page search finds devices despite typos', async () => {
  for (const [name, addr] of [['Living room TV', '192.168.50.91'], ['Sam iPhone', '192.168.50.74'], ['Kitchen speaker', '192.168.50.33']]) {
    await api('POST', '/devices', { name, addrs: [addr] });
  }
  await go('devices');
  const box = page.getByRole('searchbox', { name: 'Search devices' });
  const rows = page.locator('.card tbody tr').filter({ has: page.locator('td') });
  await box.fill('iphnoe'); // swapped letters
  await page.getByRole('link', { name: 'Sam iPhone' }).waitFor();
  assert.equal(await page.getByRole('link', { name: 'Living room TV' }).count(), 0);
  await box.fill('lvrm'); // letters in order
  await page.getByRole('link', { name: 'Living room TV' }).waitFor();
  await box.fill('50.33'); // part of an address
  await page.getByRole('link', { name: 'Kitchen speaker' }).waitFor();
  assert.equal(await page.getByRole('link', { name: 'Sam iPhone' }).count(), 0);
  if (process.env.DEVICE_SEARCH_SHOT) { await box.fill('kichen'); await page.screenshot({ path: process.env.DEVICE_SEARCH_SHOT }); }
  await box.press('Escape');
  await page.getByRole('link', { name: 'Sam iPhone' }).waitFor();
  assert.ok(await rows.count() >= 3);
});

step('a group uses its own blocklists and targeted custom rules', async () => {
  // A list switched off for the household, and a device in a Kids group.
  const set = await api('GET', '/settings');
  const lists = (set.effective.Filtering.Lists || []).concat([{ name: 'Kids only list', url: node.kidsListURL, enabled: false }]);
  await api('PATCH', '/settings', { lists });
  await api('POST', '/devices', { name: 'Kid tablet', addrs: ['127.0.0.20'] });
  await go('devices');
  await page.getByRole('button', { name: 'Add a group' }).click();
  const dlg = page.locator('dialog[open]');
  await dlg.locator('#gname').fill('Kids');
  await dlg.getByLabel('Kid tablet').check();
  await dlg.locator('#glmode').selectOption('choose');
  await dlg.getByLabel(/Kids only list/).check();
  await dlg.getByLabel('Browser test list').uncheck();
  const shots = process.env.GROUP_SHOTS; // folder for PR screenshots
  if (shots) await dlg.screenshot({ path: path.join(shots, 'group-editor.png') });
  await dlg.getByRole('button', { name: 'Save' }).click();
  await page.locator('.card', { hasText: 'Own lists: Kids only list' }).first().waitFor();
  await until('the kids list to load', async () => {
    const st = await api('GET', '/status');
    return (st.filter && st.filter.lists || []).some(x => x.name === 'Kids only list' && x.rules === 1);
  }, 30000);
  const kid = (n) => lookup(node.dnsPort, n, 3000, '127.0.0.20');
  await until('the kids list to block', async () => (await kid('grownup.listed.test')).a[0] === '0.0.0.0');
  assert.notEqual((await lookup(node.dnsPort, 'grownup.listed.test')).a[0], '0.0.0.0', 'household devices skip a groups-only list');
  assert.notEqual((await kid('ads.listed.test')).a[0], '0.0.0.0', 'the group left the household list out');
  assert.deepEqual((await lookup(node.dnsPort, 'ads.listed.test')).a, ['0.0.0.0']);
  // Settings shows which group uses the list.
  await go('blocklists');
  await page.locator('[data-list=lists] tr', { hasText: 'Kids' }).first().waitFor();
  if (shots) await page.locator('.card', { has: page.locator('[data-list=lists]') }).screenshot({ path: path.join(shots, 'blocklists-groups-column.png') });
  // A custom rule for the group only.
  const rules = (set.effective.Filtering.Rules || []).concat(['||homework-free.test^$client=Kids']);
  await api('PATCH', '/settings', { rules });
  await until('the targeted rule', async () => (await kid('homework-free.test')).a[0] === '0.0.0.0');
  assert.notEqual((await lookup(node.dnsPort, 'homework-free.test')).a[0], '0.0.0.0', 'a $client rule is for the group only');
  await go('devices');
  await page.locator('.card', { hasText: 'Groups' }).getByRole('button', { name: 'Edit' }).first().click();
  await page.locator('dialog[open]').getByText('||homework-free.test^$client=Kids').waitFor();
  if (shots) {
    await page.locator('dialog[open]').getByText('Also for this group').scrollIntoViewIfNeeded();
    await page.locator('dialog[open]').screenshot({ path: path.join(shots, 'group-editor-targeted.png') });
  }
  await page.locator('dialog[open]').getByRole('button', { name: 'Cancel' }).click();
  if (shots) {
    await page.locator('.card', { hasText: 'Give some devices their own rules' }).screenshot({ path: path.join(shots, 'groups-table.png') });
    await go('rules');
    await page.locator('.card', { has: page.getByRole('heading', { name: /^Custom rules/ }) }).screenshot({ path: path.join(shots, 'custom-rules-help.png') });
  }
});

// teleporterV5 builds a Pi-hole 5 Teleporter file (tar.gz) in memory.
function teleporterV5(files) {
  const zlib = require('node:zlib');
  const blocks = [];
  for (const [name, text] of Object.entries(files)) {
    const data = Buffer.from(text);
    const h = Buffer.alloc(512);
    h.write(name, 0);
    h.write('0000644\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
    h.write(data.length.toString(8).padStart(11, '0') + '\0', 124);
    h.write('00000000000\0', 136);
    h.write('        ', 148); h.write('0', 156); h.write('ustar\0', 257); h.write('00', 263);
    let sum = 0; for (const b of h) sum += b;
    h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
    blocks.push(h, data, Buffer.alloc((512 - data.length % 512) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return zlib.gzipSync(Buffer.concat(blocks));
}

step('import from Pi-hole: read only, preview, import, then undo in one step', async () => {
  // A fake Pi-hole 6 that records every request.
  const http = require('node:http');
  const seen = [];
  const send = (res, code, v) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(v)); };
  const ph = http.createServer((req, res) => {
    seen.push(req.method + ' ' + req.url);
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      if (req.url === '/api/auth') {
        if (req.method === 'GET') return send(res, 401, { session: { valid: false, totp: false } });
        if (req.method === 'DELETE') { res.writeHead(204); return res.end(); }
        const ok = JSON.parse(body || '{}').password === 'pihole-pw';
        return send(res, ok ? 200 : 401, { session: { valid: ok, totp: false, sid: ok ? 'sid1' : null } });
      }
      if (req.headers['x-ftl-sid'] !== 'sid1') return send(res, 401, { error: { key: 'unauthorized' } });
      const answers = {
        '/api/info/version': { version: { core: { local: { version: 'v6.1.4' } } } },
        '/api/lists': { lists: [] },
        '/api/domains': { domains: [
          { domain: 'pihole-blocked.test', type: 'deny', kind: 'exact', groups: [0], enabled: true },
          { domain: 'teen-blocked.test', type: 'deny', kind: 'exact', groups: [5], enabled: true }] },
        '/api/groups': { groups: [{ id: 0, name: 'Default', enabled: true }, { id: 5, name: 'Teens', enabled: true }] },
        '/api/clients': { clients: [{ client: '127.0.0.40', comment: 'Teen laptop', groups: [0, 5] }] },
        '/api/config': { config: { dns: { upstreams: ['127.0.0.1#5335'], hosts: ['127.0.0.41 pihole-nas.lan'], blocking: { active: true, mode: 'NULL' } }, dhcp: { active: false, hosts: [] } } },
      };
      if (req.method !== 'GET' || !answers[req.url]) return send(res, 404, { error: { key: 'not_found' } });
      send(res, 200, answers[req.url]);
    });
  });
  await new Promise(r => ph.listen(0, '127.0.0.1', r));
  try {
    const before = await api('GET', '/settings');
    await go('import');
    await page.getByRole('button', { name: 'Pi-hole', exact: true }).click();
    await page.getByRole('button', { name: 'Connect to Pi-hole' }).click();
    await page.locator('#phurl').fill('http://127.0.0.1:' + ph.address().port + '/admin');
    await page.locator('#phpass').fill('pihole-pw');
    await page.getByRole('button', { name: 'Read settings' }).click();
    await page.getByText('Found Pi-hole v6.1.4').waitFor();
    // Unbound on the Pi-hole itself can't be reached from DNServ.
    await page.getByText(/resolver on the Pi-hole machine itself/).first().waitFor({ state: 'attached' });
    await page.getByRole('button', { name: 'Import selected' }).click();
    await heading('Imported from Pi-hole').waitFor();
    // The import only read from Pi-hole, and signed out again.
    assert.ok(seen.every(r => r.startsWith('GET ') || r === 'POST /api/auth' || r === 'DELETE /api/auth'), 'Pi-hole was sent ' + seen.join(', '));
    assert.ok(seen.includes('DELETE /api/auth'), 'signed out of Pi-hole');
    const teen = (n) => lookup(node.dnsPort, n, 3000, '127.0.0.40');
    await until('the imported rule to block', async () => (await lookup(node.dnsPort, 'pihole-blocked.test')).a[0] === '0.0.0.0');
    await until('the imported group rule to block', async () => (await teen('teen-blocked.test')).a[0] === '0.0.0.0');
    assert.notEqual((await lookup(node.dnsPort, 'teen-blocked.test')).a[0], '0.0.0.0', 'a Teens rule is for the group only');
    assert.deepEqual((await lookup(node.dnsPort, 'pihole-nas.lan')).a, ['127.0.0.41']);
    // Undo puts everything back.
    await page.getByRole('button', { name: 'Undo this import' }).click();
    await page.getByText(/Undone: settings, devices and groups/).waitFor();
    const after = await api('GET', '/settings');
    assert.deepEqual(after.effective.Filtering.Rules, before.effective.Filtering.Rules);
    const devs = await api('GET', '/devices');
    assert.ok(!devs.some(d => d.name === 'Teen laptop'), 'undo removed the imported device');
    await until('the rule to stop blocking', async () => (await lookup(node.dnsPort, 'pihole-blocked.test')).a[0] !== '0.0.0.0');

    // A Teleporter file: junk is refused, a real one shows the preview.
    await go('import');
    await page.getByRole('button', { name: 'Upload a Teleporter file' }).click();
    await page.locator('#phfile').setInputFiles({ name: 'notes.txt', mimeType: 'text/plain', buffer: Buffer.from('not a backup') });
    await page.getByRole('button', { name: 'Read file' }).click();
    await page.locator('.msg.err', { hasText: 'Teleporter' }).waitFor();
    problems.length = 0; // the refused upload is expected
    const tgz = teleporterV5({ 'blacklist.exact.json': '[{"id":1,"type":1,"domain":"teleported.test","enabled":1}]', 'domainlist_by_group.json': '[{"domainlist_id":1,"group_id":0}]', 'group.json': '[{"id":0,"enabled":1,"name":"Default"}]' });
    await page.locator('#phfile').setInputFiles({ name: 'pi-hole-teleporter.tar.gz', mimeType: 'application/gzip', buffer: tgz });
    await page.getByRole('button', { name: 'Read file' }).click();
    await page.getByText('Found Pi-hole 5').waitFor();
    await page.getByText('teleported.test').first().waitFor();
    await page.getByRole('button', { name: 'Cancel' }).click();
  } finally {
    ph.close();
  }
});

step('a device keeps its group by hardware address when its address changes', async () => {
  const mac = '02:00:00:00:00:30';
  node.neighbors([{ ip: '127.0.0.30', mac }]);
  await go('devices');
  const card = page.locator('#macs');
  await card.getByRole('button', { name: 'Turn on' }).click();
  await lookup(node.dnsPort, 'hello.test', 3000, '127.0.0.30');
  // Without an updater here, the helper's table is what counts.
  await until('the helper to show as running', async () => {
    await go('devices');
    return (await page.locator('#macs').getByText('Helper running').count()) > 0;
  }, 20000);
  const row = page.locator('tbody tr', { hasText: 'MAC ' + mac });
  await row.getByRole('button', { name: 'Name it' }).click();
  const dlg = page.locator('dialog[open]');
  assert.equal(await dlg.locator('#dmacs').inputValue(), mac, 'the hardware address is filled in');
  await dlg.locator('#dname').fill('Moving laptop');
  await dlg.locator('#dgroup').selectOption({ label: 'Kids' });
  await dlg.getByRole('button', { name: 'Save' }).click();
  await page.getByRole('link', { name: 'Moving laptop' }).waitFor();
  const from = (ip) => lookup(node.dnsPort, 'homework-free.test', 3000, ip);
  await until('the group to apply', async () => (await from('127.0.0.30')).a[0] === '0.0.0.0');
  // DHCP moves the laptop to .31 and gives .30 to something else.
  node.neighbors([{ ip: '127.0.0.31', mac }, { ip: '127.0.0.30', mac: '02:00:00:00:00:99' }]);
  await until('the group to follow the laptop', async () => (await from('127.0.0.31')).a[0] === '0.0.0.0', 20000);
  assert.notEqual((await from('127.0.0.30')).a[0], '0.0.0.0', 'the old address no longer gets the group');
  await api('PATCH', '/settings', { device_macs: false });
});

step('custom rules read as a list of what is blocked and allowed', async () => {
  const before = (await api('GET', '/settings')).effective.Filtering.Rules || [];
  await api('PATCH', '/settings', { rules: before.concat(['||readable.test^$important', '@@||readable.test^']) });
  await go('rules');
  const card = page.locator('.card', { has: page.getByRole('heading', { name: /^Custom rules/ }) });
  await card.getByRole('button', { name: 'List', exact: true }).click();
  // The targeted rule from the group step shows who it's for.
  await card.locator('.rules-sect.block li', { hasText: 'homework-free.test' }).getByText('Only for Kids').waitFor();
  // An allow rule beats a block rule, and the list says so.
  const blocked = card.locator('.rules-sect.block li', { hasText: 'readable.test' });
  await blocked.getByText('Important', { exact: true }).waitFor();
  await blocked.getByText(/Never blocks: your allow rule for readable.test wins/).waitFor();
  // Add one from the list, flip it to allowed, remove the old allow rule, and save.
  await card.getByLabel('Domain to add').fill('https://added.test/path');
  await card.getByRole('button', { name: 'Add', exact: true }).click();
  const added = card.locator('.rules-sect.block li', { hasText: 'added.test' });
  await added.getByRole('button', { name: 'Allow instead' }).click();
  await card.locator('.rules-sect.allow li', { hasText: 'added.test' }).waitFor();
  await card.getByRole('button', { name: 'Remove @@||readable.test^' }).click();
  assert.equal(await blocked.getByText(/Never blocks/).count(), 0);
  // The text view holds the same rules.
  await card.getByRole('button', { name: 'Text', exact: true }).click();
  assert.match(await card.locator('textarea[name=rules]').inputValue(), /^@@\|\|added\.test\^$/m);
  await card.getByRole('button', { name: 'Save' }).click();
  await until('the saved rules', async () => {
    const r = (await api('GET', '/settings')).effective.Filtering.Rules;
    return r.includes('@@||added.test^') && !r.includes('@@||readable.test^');
  });
  await card.getByRole('button', { name: 'List', exact: true }).click(); // leave the default view for later steps
  await api('PATCH', '/settings', { rules: before });
});

step('performance shows how full the cache is, and the size can change', async () => {
  await go('performance');
  const card = page.locator('.card', { has: page.getByRole('heading', { name: 'How full the cache is' }) });
  await card.waitFor();
  assert.match(await card.innerText(), /of 100,000 answers/);
  await go('upstream?card=cache');
  await page.fill('#csize', '50000');
  await page.locator('#csize').locator('xpath=ancestor::form').getByRole('button', { name: 'Save' }).click();
  await until('the new size', async () => (await api('GET', '/settings')).effective.Cache.MaxEntries === 50000);
  await go('performance');
  await page.getByText(/of 50,000 answers/).first().waitFor();
});

step('arranging the dashboard is saved with the account', async () => {
  await go('');
  await page.getByRole('button', { name: 'Arrange' }).click();
  await page.locator('.d-check .arrange-bar').getByRole('button', { name: 'Hide' }).click();
  await page.getByRole('button', { name: 'Done' }).click();
  await toastSays('Dashboard layout saved');
  await page.reload(); await page.waitForLoadState('networkidle');
  await heading('Dashboard').waitFor();
  assert.equal(await page.locator('.d-check').isVisible(), false, 'hidden card stays hidden');
  const me = await api('GET', '/auth/me');
  assert.ok((me.dashboard || []).includes('-check:m'), 'saved: ' + me.dashboard);
  // A layout saved before the defaults changed names cards without their
  // size; those cards keep the size they had then (small: 4 of 12).
  await api('PUT', '/auth/dashboard', { layout: ['tiles', 'perf', 'top', 'check'] });
  await page.reload(); await page.waitForLoadState('networkidle');
  await heading('Dashboard').waitFor();
  const span = await page.locator('.d-check').evaluate(el => getComputedStyle(el).gridColumnStart);
  assert.equal(span, 'span 4', 'old layout keeps small cards small');
  await api('PUT', '/auth/dashboard', { layout: [] });
});

step('backups: set a passphrase and download a backup', async () => {
  await go('backups');
  await page.fill('#pp', 'browser test passphrase');
  await page.fill('#pp2', 'browser test passphrase');
  await page.fill('#bpw', PASS);
  await page.getByRole('button', { name: 'Set up backups' }).click();
  const [dl] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download a backup now' }).click()]);
  const size = fs.statSync(await dl.path()).size;
  assert.ok(size > 100, 'backup file has ' + size + ' bytes');
  // Encrypted: the admin's name isn't readable in the file.
  assert.ok(!fs.readFileSync(await dl.path()).includes(Buffer.from(USER + '"')), 'backup is encrypted');
  // Where backups go: this server is on, the others offer set-up dialogs.
  await page.getByRole('heading', { name: 'Where backups go' }).waitFor();
  assert.equal(await page.locator('.dest.on').count(), 1);
  await page.locator('.dest', { hasText: 'Network share' }).getByRole('button', { name: 'Set up' }).click();
  await page.getByRole('dialog').getByLabel('Share').waitFor();
  await page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click();
});

step('a viewer signs in, sets up two-factor and can only look', async () => {
  await go('users');
  const pass = 'viewer temporary pass 1';
  await page.getByLabel('Username').fill('viewer1');
  await page.getByLabel('Temporary password').fill(pass);
  await page.getByRole('button', { name: 'Add user' }).click();
  await page.getByRole('dialog').getByText('Added viewer1').waitFor();
  // The viewer, in a browser of their own.
  const vc = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const vp = await vc.newPage();
  vp.setDefaultTimeout(10000);
  vp.on('pageerror', e => problems.push('viewer page error: ' + e.message));
  try {
    await vp.goto(node.url);
    await vp.fill('#username', 'viewer1');
    await vp.fill('#password', pass);
    await vp.click('button[type=submit]');
    await vp.locator('details summary').click();
    const vo = authenticator((await vp.locator('details code').innerText()).replace(/\s+/g, ''));
    await vp.fill('#code', await vo.next());
    await vp.getByRole('button', { name: 'Turn on two-factor sign-in' }).click();
    await vp.locator('input[type=checkbox]').check();
    await vp.getByRole('button', { name: 'Continue' }).click();
    await vp.getByRole('heading', { name: 'Dashboard', exact: true }).waitFor();
    const nav = await vp.locator('nav').innerText();
    for (const hidden of ['Blocklists', 'Custom rules', 'Upstream', 'General', 'Users', 'Servers', 'Backups', 'Query log', 'Audit log']) assert.ok(!nav.includes(hidden), 'viewer menu has ' + hidden);
    assert.equal(await vp.locator('.d-check').getByRole('button', { name: 'Block', exact: true }).count(), 0, 'viewer gets no Block button');
    // The API refuses changes too, not just the menu.
    const status = await vp.evaluate(async () => (await fetch('/api/v1/settings', { method: 'PATCH', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: '{"filtering_enabled":false}' })).status);
    assert.equal(status, 403);
  } finally {
    await vc.close();
  }
});

step('block page: blocked sites point at a page that says why', async () => {
  const get = (host) => new Promise((resolve, reject) => {
    const req = require('node:http').get({ host: '127.0.0.1', port: node.pagePort, path: '/', headers: { Host: host } }, res => {
      let body = '';
      res.on('data', d => { body += d; });
      res.on('end', () => resolve({ status: res.statusCode, body }));
    });
    req.on('error', reject);
  });
  const s0 = await api('GET', '/settings');
  await api('PATCH', '/settings', { rules: [...(s0.effective.Filtering.Rules || []), '||page.blockme.test^'] });
  await go('blocklists');
  await page.locator('#bmode').selectOption('page');
  await page.getByLabel('Address that shows the page (IPv4)').fill('127.0.0.1');
  await page.getByLabel('Note on the page (optional)').fill('Ask the office manager.');
  await page.locator('#bmode').locator('xpath=ancestor::form').getByRole('button', { name: 'Save' }).click();
  await until('the block page address', async () => (await lookup(node.dnsPort, 'x.page.blockme.test')).a[0] === '127.0.0.1');
  const r = await until('the block page', async () => { const x = await get('x.page.blockme.test'); return x.status === 403 && x; });
  assert.match(r.body, /This site is blocked on this network/);
  assert.match(r.body, /x\.page\.blockme\.test/);
  assert.match(r.body, /a rule on this network/);
  assert.match(r.body, /Ask the office manager\./);
  // Back to 0.0.0.0: the page server stops.
  await go('blocklists');
  await page.locator('#bmode').selectOption('null_ip');
  await page.locator('#bmode').locator('xpath=ancestor::form').getByRole('button', { name: 'Save' }).click();
  await until('0.0.0.0 again', async () => (await lookup(node.dnsPort, 'y.page.blockme.test')).a[0] === '0.0.0.0');
  await until('the page server to stop', async () => { try { await get('x.page.blockme.test'); return false; } catch (_) { return true; } });
  await api('PATCH', '/settings', { rules: s0.effective.Filtering.Rules || [] });
});

step('single sign-on: set up, then a new person signs in with the provider', async () => {
  const idp = await fakeIdP();
  try {
    await go('users');
    const card = page.locator('#card-sso');
    await card.getByText('/api/v1/auth/sso/callback').waitFor();
    await card.getByLabel('Button name').fill('Test ID');
    await card.getByLabel('Issuer address').fill(idp.url);
    await card.getByLabel('Client ID').fill('dnserv');
    await card.getByLabel('Client secret').fill('s3cret');
    await card.getByRole('button', { name: 'Test' }).click();
    await card.getByText('Found the provider').waitFor();
    await card.getByLabel(/already requires two-factor/).check();
    await card.getByLabel(/Add new people as viewers/).check();
    await card.getByLabel('Only from these email domains').fill('example.com');
    await card.getByRole('button', { name: 'Turn on' }).click();
    await toastSays('Single sign-on saved.');
    const saved = await api('GET', '/sso');
    assert.equal(saved.has_secret, true);
    assert.equal(saved.client_secret, undefined);

    // Someone new, in a browser of their own.
    const vc = await browser.newContext({ viewport: { width: 1280, height: 900 } });
    const vp = await vc.newPage();
    vp.setDefaultTimeout(10000);
    vp.on('pageerror', e => problems.push('sso page error: ' + e.message));
    try {
      idp.as({ sub: 'u-9', email: 'nobody@elsewhere.test', email_verified: true });
      await vp.goto(node.url);
      await vp.getByRole('button', { name: 'Sign in with Test ID' }).click();
      await vp.getByText(/isn.t allowed to sign in here/).waitFor();
      idp.as({ sub: 'u-1', email: 'sam@example.com', email_verified: true });
      await vp.getByRole('button', { name: 'Sign in with Test ID' }).click();
      await vp.getByRole('heading', { name: 'Dashboard', exact: true }).waitFor();
      assert.ok(!(await vp.locator('nav').innerText()).includes('Users'), 'new SSO users are viewers');
    } finally {
      await vc.close();
    }
    await go('users');
    const row = page.locator('tr', { hasText: 'sam@example.com' });
    await row.getByText('SSO', { exact: true }).waitFor();
    await page.locator('#card-sso').getByText(/1 linked/).waitFor();
    // Turn it off again; the sign-in page loses the button.
    await page.locator('#card-sso').getByRole('button', { name: 'Turn off' }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Turn off' }).click();
    await toastSays('Single sign-on is off.');
  } finally {
    await idp.close();
  }
});

step('pages fit a phone screen', async () => {
  await page.setViewportSize({ width: Number(process.env.PHONE_WIDTH) || 390, height: 844 });
  try {
    for (const hash of ['', 'queries', 'settings', 'names', 'analytics', 'performance']) {
      await go(hash);
      await page.waitForTimeout(300);
      const over = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      // Name what sticks out (outside anything meant to scroll sideways).
      const wide = over > 1 ? await page.evaluate(() => [...document.querySelectorAll('main *')]
        .filter(e => e.getBoundingClientRect().right > window.innerWidth + 1 && !e.closest('.scroll'))
        .slice(-3).map(e => e.tagName.toLowerCase() + (e.className ? '.' + String(e.className).split(' ').join('.') : '') + ' "' + (e.textContent || '').trim().slice(0, 40) + '"').join('; ')) : '';
      assert.ok(over <= 1, '#/' + hash + ' scrolls sideways by ' + over + 'px on a phone: ' + wide);
    }
  } finally {
    await page.setViewportSize({ width: 1280, height: 900 });
  }
});

step('sign out and back in with the authenticator', async () => {
  await go('');
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.locator('#username').or(page.locator('input[name=username]')).first().fill(USER);
  await page.locator('#password').or(page.locator('input[name=password]')).first().fill(PASS);
  await page.click('button[type=submit]');
  await page.getByLabel('Authentication code').fill(await otp.next());
  await page.click('button[type=submit]');
  await heading('Dashboard').waitFor();
  // A wrong password is refused.
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.locator('#username').or(page.locator('input[name=username]')).first().fill(USER);
  await page.locator('#password').or(page.locator('input[name=password]')).first().fill('wrong password');
  await page.click('button[type=submit]');
  await page.locator('.msg.err').first().waitFor();
  problems.length = 0; // the 401 is expected
});

step('add a passkey, then sign in with it', async () => {
  // Passkeys need a secure context and a name: localhost is both.
  const base = node.url.replace('127.0.0.1', 'localhost');
  const pc = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const pp = await pc.newPage();
  pp.setDefaultTimeout(10000);
  const signedIn = () => pp.getByRole('heading', { name: 'Your account', exact: true }).waitFor();
  pp.on('pageerror', e => problems.push('passkey page error: ' + e.message));
  try {
    const cdp = await pc.newCDPSession(pp);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
    await pp.goto(base);
    await pp.fill('#username', USER);
    await pp.fill('#password', PASS);
    await pp.click('button[type=submit]');
    await pp.getByLabel('Authentication code').fill(await otp.next());
    await pp.click('button[type=submit]');
    await pp.getByRole('heading', { name: 'Dashboard', exact: true }).waitFor();
    await pp.goto(base + '#/account');
    await pp.getByRole('button', { name: 'Add a passkey' }).click();
    await pp.fill('#pkname', 'Test laptop');
    await pp.fill('#pkpw', PASS);
    await pp.getByRole('dialog').getByRole('button', { name: 'Continue' }).click();
    await pp.getByRole('cell', { name: 'Test laptop' }).waitFor();
    // Signed out, the passkey alone signs back in.
    await pp.getByRole('navigation').getByRole('button', { name: 'Sign out' }).click();
    await pp.getByRole('button', { name: 'Sign in with a passkey' }).click();
    await signedIn();
    // And it can stand in for the code after the password.
    await pp.getByRole('navigation').getByRole('button', { name: 'Sign out' }).click();
    await pp.fill('#username', USER);
    await pp.fill('#password', PASS);
    await pp.click('button[type=submit]');
    await pp.getByRole('button', { name: 'Use a passkey instead' }).click();
    await signedIn();
    // Removing it.
    await pp.goto(base + '#/account');
    await pp.getByRole('button', { name: 'Remove' }).click();
    await pp.getByRole('dialog').getByRole('button', { name: 'Remove' }).click();
    await pp.getByRole('cell', { name: 'Test laptop' }).waitFor({ state: 'detached' });
  } catch (e) {
    throw new Error(e.message + '\npage says: ' + (await pp.locator('body').innerText().catch(() => '?')).slice(0, 500));
  } finally {
    await pc.close();
  }
});
