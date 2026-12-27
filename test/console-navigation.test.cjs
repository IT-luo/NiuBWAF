const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = readFileSync(path.join(__dirname, '../internal/web/app.js'), 'utf8');

test('navigation works in browsers without Object.hasOwn', () => {
  const opened = [];
  const context = vm.createContext({
    currentAccount: {role: 'admin'},
    $: () => ({classList: {contains: () => false}}),
    disposeCharts() {}, closeLive() {}, stopReputation() {}, dashTimer: null,
    location: {hash: '#/sites'}, consoleNav: {querySelectorAll: () => []},
    canOpen: view => view !== 'accounts',
  });
  const route = source.slice(source.indexOf('function route()'), source.indexOf("window.addEventListener('hashchange', route)"));
  const viewNames = route.match(/const views = \{([^}]+)\}/)[1].split(',');
  for (const entry of viewNames) {
    const name = entry.trim().split(':').pop();
    context[name] = () => opened.push(name);
  }
  vm.runInContext('delete Object.hasOwn;\n' + route, context);
  for (const hash of ['#/sites', '#/toString', '#/accounts']) {
    context.location.hash = hash;
    context.route();
  }
  assert.deepEqual(opened, ['sites', 'dashboard', 'dashboard']);
});

test('attack logs distinguish site CC rejections from interface rate limits', () => {
  const ctx = vm.createContext({esc: String});
  const definition = source.slice(source.indexOf('const actionTag ='), source.indexOf('function attackDescriptionCell('));
  const tag = vm.runInContext(definition + '\nactionTag', ctx);
  assert.match(tag('cc', 0), /开启或观察时计入本站 CC 自动封禁.*站点 CC 限频/);
  assert.match(tag('cc', 200001), /不计入本站 CC 自动封禁.*接口限流/);
  assert.match(tag('auto_shield', 200001), /自动加盾/);
});

test('request diagnostic modal escapes paths and omits missing paths', async () => {
  const result = {isConnected: true};
  const form = {elements: {requestID: {value: '0123456789ab'}}, querySelector: () => ({})};
  const nodes = {'#modal-root': {}, '#diagnostic-form': form, '#diagnostic-result': result};
  let item;
  const ctx = vm.createContext({$: id => nodes[id], api: async () => item, inspectionTime: () => ''});
  vm.runInContext(source.match(/^const esc = .*$/m)[0], ctx);
  vm.runInContext(source.slice(source.indexOf('function openRequestDiagnostic('), source.indexOf('function exportCSV()', source.indexOf('function openRequestDiagnostic('))), ctx);
  for (const path of ['/a%2Fb&c', '', undefined]) {
    item = {path};
    ctx.openRequestDiagnostic(form.elements.requestID.value);
    await new Promise(resolve => setImmediate(resolve));
    if (path) assert.match(result.innerHTML, /<dt>请求路径<\/dt><dd>\/a%2Fb&amp;c<\/dd>/);
    else assert.doesNotMatch(result.innerHTML, /请求路径/);
  }
});

function consolePages() {
  const nodes = new Map();
  const pending = [];
  const failures = [];
  const urls = [];
  const downloads = [];
  const toasts = [];
  const charts = [];
  const main = {
    listeners: [],
    addEventListener(type, handler) { if (type === 'click') this.listeners.push(handler); },
    querySelectorAll() { return this.buttons; },
    set innerHTML(html) {
      for (const node of nodes.values()) node.isConnected = false;
      nodes.clear();
      this.buttons = Array.from(html.matchAll(/data-rank="([^"]+)"/g), ([, rank]) => ({
        dataset: {rank}, addEventListener(type, handler) { this[type] = handler; }
      }));
      for (const [, id, value] of html.matchAll(/id="([^"]+)"(?:[^>]*? value="([^"]*)")?/g)) {
        nodes.set('#' + id, { isConnected: true, value: value || '', innerHTML: '', querySelectorAll: () => [],
          addEventListener(type, listener) { this[type] = listener; } });
      }
    },
  };
  const context = vm.createContext({
    $: id => id === '#main' ? main : nodes.get(id) || null,
    currentAccount: {role: 'admin'}, pageHead: (_, __, actions) => actions || '', ico: () => '',
    confirm: () => true, URLSearchParams, location: {hash: '#/logs'},
    toast: message => toasts.push(message), esc: String, emptyHTML: (_, message) => message,
    api: url => new Promise((resolve, reject) => { urls.push(url); pending.push(resolve); failures.push(reject); }),
    card: (_, amount) => String(amount),
    tipStyle: {}, axisStyle: {}, areaGrad: () => ({}),
    secretField: () => '',
    window: {addEventListener() {}, open(url) { downloads.push(url); }},
    barOpt: () => ({}), setInterval: () => 1, dashTimer: null,
    mkChart(node, options) {
      const chart = {node, options, setOption(next) { this.options = next; }};
      charts.push(chart);
      return chart;
    },
    setChartOption(chart, options, notMerge) { chart.setOption(options, notMerge); },
  });
  vm.runInContext(source.slice(source.indexOf('let logPage ='), source.indexOf('function openRequestDiagnostic(')), context);
  vm.runInContext(source.slice(source.indexOf('function exportCSV()'), source.indexOf('/* ---------------- 规则调优')), context);
  vm.runInContext(readFileSync(path.join(__dirname, '../internal/web/incident-operations.js'), 'utf8'), context);
  vm.runInContext(source.slice(source.indexOf('async function audit()'), source.indexOf("window.addEventListener('resize'")), context);
  vm.runInContext(source.slice(source.indexOf('const countryDisplayNames ='), source.indexOf('function liveRow(')), context);
  vm.runInContext(source.slice(source.indexOf('const fmtN ='), source.indexOf('async function sites()')), context);
  vm.runInContext(source.slice(source.indexOf('async function settings()'), source.indexOf('async function saveBotPolicy()')), context);
  return { run: code => vm.runInContext(code, context), pending, failures, urls, downloads, toasts, nodes, charts, main };
}

test('reputation link opens individual logs with the requested IP and time range', () => {
  const {run, urls} = consolePages();
  run(`location.hash = '#/logs?ip=2001%3Adb8%3A%3A12&from=2026-12-10+21%3A00%3A00&to=2026-12-11+03%3A00%3A00'; logGrouped = true; logs()`);
  const url = new URL(urls[0], 'https://console.invalid');
  assert.equal(url.pathname, '/api/logs');
  assert.equal(url.searchParams.get('ip'), '2001:db8::12');
  assert.equal(url.searchParams.get('from'), '2026-12-10 21:00:00');
  assert.equal(url.searchParams.get('to'), '2026-12-11 03:00:00');
});

test('clearing grouped attack logs refreshes the snapshot and keeps applied filters', async () => {
  const {run, pending, urls, nodes} = consolePages();
  run('logGrouped = true; logs()');
  nodes.get('#q-domain').value = 'applied.example';
  run('searchAttackLogs()');
  pending[1]({groups: [], total_groups: 0, total_events: 0, size: 20, snapshot: 'stale'});
  await new Promise(setImmediate);
  nodes.get('#q-domain').value = 'draft.example';
  const clearing = run('clearAttackLogs()');
  pending[2]({deleted: 1});
  await clearing;
  assert.match(urls[3], /domain=applied\.example/);
  assert.doesNotMatch(urls[3], /snapshot=/);
  pending[0]({groups: [], total_groups: 0, total_events: 0, size: 20, snapshot: 'old'});
  pending[3]({groups: [], total_groups: 0, total_events: 0, size: 20, snapshot: 'fresh'});
});

test('attack-log paging keeps the applied filters until the next search', async () => {
  const {run, pending, urls, nodes} = consolePages();
  run('logs()');
  nodes.get('#q-domain').value = 'applied.example';
  run('searchAttackLogs()');
  pending[1]({list: [], size: 20, has_more: true, snapshot: '19:35'});
  await new Promise(setImmediate);
  nodes.get('#q-domain').value = 'draft.example';
  run('changeAttackLogPage(2)');
  run('searchAttackLogs()');
  assert.match(urls[2], /page=2.*domain=applied\.example/);
  assert.match(urls[2], /snapshot=19%3A35/);
  assert.match(urls[3], /page=1.*domain=draft\.example/);
  assert.doesNotMatch(urls[3], /snapshot=/);
  for (const resolve of pending) resolve({list: [], total: 0, size: 20});
});

for (const grouped of [false, true]) {
  test(`attack log pagination ignores repeated clicks and can retry after failure (${grouped ? 'grouped' : 'individual'})`, async () => {
    const {run, pending, failures, urls, toasts, nodes} = consolePages();
    run(`logGrouped = ${grouped}; logs()`);
    const response = grouped
      ? {groups: [], total_groups: 50, total_events: 50, size: 20, snapshot: 'initial'}
      : {list: [], size: 20, has_more: true, snapshot: '19:35'};
    pending[0](response);
    await new Promise(setImmediate);
    const pager = nodes.get('#log-pager');
    const next = {disabled: false};
    pager.querySelectorAll = selector => {
      assert.equal(selector, 'button:not(:disabled)');
      return next.disabled ? [] : [next];
    };
    assert.match(pager.innerHTML, /changeAttackLogPage\(2\)/);
    const page = run('changeAttackLogPage(2)');
    assert.equal(next.disabled, true);
    run('changeAttackLogPage(2); changeAttackLogPage(3)');
    assert.equal(urls.length, 2);
    failures[1](new Error('request failed'));
    await page;
    assert.equal(next.disabled, false);
    assert.match(pager.innerHTML, /changeAttackLogPage\(2\)/);
    assert.deepEqual(toasts, ['request failed']);
    const retry = run('changeAttackLogPage(2)');
    assert.match(urls[2], /[?&]page=2(?:&|$)/);
    pending[2](response);
    await retry;
    assert.equal(run('logPage'), 2);
    assert.match(pager.innerHTML, /changeAttackLogPage\(1\)/);
  });
}

test('attack log CSV uses applied filters and keeps the reputation time range', () => {
  const {run, nodes, downloads} = consolePages();
  run(`location.hash = '#/logs?ip=192.0.2.11&from=2026-12-10+21%3A00%3A00&to=2026-12-11+03%3A00%3A00'; logs()`);
  nodes.get('#q-domain').value = 'applied.example';
  nodes.get('#q-action').value = 'waf';
  run('searchAttackLogs()');
  nodes.get('#q-domain').value = 'draft.example';
  nodes.get('#q-action').value = 'semantic';
  run('exportCSV()');
  const url = new URL(downloads[0], 'https://console.invalid');
  assert.equal(url.pathname, '/api/logs/export');
  assert.deepEqual(Object.fromEntries(url.searchParams), {
    ip: '192.0.2.11', domain: 'applied.example', action: 'waf',
    from: '2026-12-10 21:00:00', to: '2026-12-11 03:00:00',
  });
  run('searchAttackLogs(); exportCSV()');
  assert.match(downloads[1], /domain=draft\.example&action=semantic/);
});

test('late attack-log responses after navigation do not show errors', async () => {
  const {run, pending, toasts, nodes} = consolePages();
  run('logs()');
  const secondQuery = run('loadLogs()');
  const next = run('audit()');
  pending[2]([]);
  await next;
  pending[0]({list: [], total: 0, size: 20});
  pending[1]({list: [], total: 0, size: 20});
  await secondQuery;
  assert.deepEqual(toasts, []);
  assert.equal(nodes.get('#audit-body').innerHTML, '暂无审计记录');
});

test('returning to attack logs discards the previous page response', async () => {
  const {run, pending, toasts, nodes} = consolePages();
  run('logs()');
  run('audit()');
  run('logs()');
  const current = run('loadLogs()');
  pending[3]({list: [], total: 25, size: 20});
  await current;
  pending[0]({list: [], total: 77, size: 20});
  pending[2]({list: [], total: 88, size: 20});
  await new Promise(setImmediate);
  assert.deepEqual(toasts, []);
  assert.match(nodes.get('#log-pager').innerHTML, /共 25 条/);
});

for (const [page, prefix, chartCount] of [['traffic', 't', 2], ['posture', 'p', 4]]) {
  test(`${page} lets the latest time range initialize charts before the initial request returns`, async () => {
    const {run, pending, toasts, nodes, charts} = consolePages();
    const initial = run(`${page}()`);
    nodes.get(`#${prefix}-span`).click({target:{closest:() => ({dataset:{h:'72'}})}});
    pending[1]({totals:{req:72}, modules:[{key:'test', count:72}]});
    await new Promise(setImmediate);
    assert.equal(charts.length, chartCount);
    assert.match(nodes.get(`#${prefix}-cards`).innerHTML, /72/);
    pending[0]({totals:{req:24}, modules:[{key:'test', count:24}]});
    await initial;
    assert.match(nodes.get(`#${prefix}-cards`).innerHTML, /72/);
    assert.equal(charts.length, chartCount);
    assert.deepEqual(toasts, []);
  });
}

test('traffic ranks regions by the selected metric before limiting the list', async () => {
  const {run, pending, nodes} = consolePages();
  const page = run('traffic()');
  const countries = Array.from({length: 10}, (_, i) => ({name: 'visit-' + i, count: 200 - i, blocked: 0}));
  countries.push({name: 'less', count: 100, blocked: 2}, {name: 'most', key: 'cn', count: 90, blocked: 90});
  pending[0]({countries});
  await page;
  const list = nodes.get('#t-geo');
  const select = v => nodes.get('#t-geo-metric').click({target: {closest: () => ({dataset: {v}})}});
  assert.doesNotMatch(list.innerHTML, /most|less/);
  select('block');
  assert.match(list.innerHTML, /most \(CN\).*90.*less/);
  assert.doesNotMatch(list.innerHTML, /visit-/);
  select('visit');
  assert.match(list.innerHTML, /visit-0.*visit-9/);
  assert.doesNotMatch(list.innerHTML, /most|less/);
});

test('traffic status slices include requests outside the first nine codes', async () => {
  const {run, pending, nodes, charts} = consolePages();
  const page = run('traffic()');
  const status = Array.from({length: 11}, (_, i) => ({key: String(200 + i), count: 10}));
  pending[0]({totals: {req: 110}, status});
  await page;
  const chart = charts.find(chart => chart.node === nodes.get('#t-status'));
  const slices = chart.options.series[0].data;
  assert.equal(slices.reduce((sum, row) => sum + row.value, 0), 110);
  assert.equal(slices.find(row => row.name === '其他').value, 20);
});

test('traffic ranking buttons belong only to the current page and time range', async () => {
  const {run, pending, nodes, main} = consolePages();
  run('var opened = []; showRankModal = (_, rows) => opened.push(rows[0].key)');
  const openRank = () => {
    const button = main.buttons.find(b => b.dataset.rank === 'host');
    if (button.disabled) return;
    button.click?.();
    for (const handler of main.listeners) handler({target: {closest: () => button}});
  };
  const first = run('traffic()');
  pending[0]({host: [{key: 'old', count: 1}]});
  await first;
  const next = run('traffic()');
  openRank();
  assert.equal(run('opened.length'), 0);
  pending[1]({host: [{key: 'current', count: 2}]});
  await next;
  openRank();
  nodes.get('#t-span').click({target: {closest: () => ({dataset: {h: '72'}})}});
  openRank();
  pending[2]({host: [{key: 'three-days', count: 3}]});
  await new Promise(setImmediate);
  openRank();
  assert.deepEqual(Array.from(run('opened')), ['current', 'three-days']);
});

test('traffic distinguishes unavailable intervals, idle hours and historic UV totals', async () => {
  const {run, pending, nodes, charts} = consolePages();
  run('card = label => label');
  const page = run('traffic()');
  pending[0]({totals: {uv: 3, uv_hourly_sum: true}, hours: [
    {ts: 0, req: 2, uv: 2}, {ts: 3600, req: 0, unobserved: true},
    {ts: 7200, req: 0, uv: 0}, {ts: 10800, req: 1, uv: 1}
  ]});
  await page;
  const chart = charts.find(chart => chart.node === nodes.get('#t-trend'));
  assert.deepEqual(Array.from(chart.options.series[0].data), [2, null, 0, 1]);
  assert.deepEqual(Array.from(chart.options.series[2].data), [2, null, 0, 1]);
  assert.match(nodes.get('#t-cards').innerHTML, /各小时独立 IP 之和/);
});

test('QPS live samples survive initial-load failures and work without Array.at', async () => {
  const nodes = {'#q-cur': {}, '#q-peak': {}, '#q-blk': {}};
  const pending = [];
  const ctx = vm.createContext({
    $: id => nodes[id],
    api: () => new Promise((resolve, reject) => pending.push({resolve, reject}))
  });
  vm.runInContext('delete Array.prototype.at;\n' + source.slice(source.indexOf('const qpsState ='), source.indexOf('const fmtN =')), ctx);
  const tick = ts => ctx.qpsTick('q', {ts, req: ts, qps: ts});
  const series = () => Array.from(vm.runInContext('qpsState.q.series', ctx), row => row.ts);
  const first = ctx.qpsInit('q');
  pending[0].reject(Error('offline'));
  await first;
  for (let i = 1; i <= 65; i++) tick(i);
  assert.equal(nodes['#q-cur'].textContent, 65);
  assert.equal(series().length, 60);
  const stale = ctx.qpsInit('q');
  const current = ctx.qpsInit('q');
  tick(72);
  tick(73);
  pending[2].resolve({ts: 72, qps: 72, series: [{ts: 71}, {ts: 72}]});
  await current;
  pending[1].resolve({ts: 70, qps: 70, series: [{ts: 70}]});
  await stale;
  tick(73);
  tick(72);
  assert.equal(nodes['#q-cur'].textContent, 73);
  assert.deepEqual(series(), [71, 72, 73]);
});

test('security settings ignores data after navigation removes the form', async () => {
  const {run, pending, toasts} = consolePages();
  const settings = run('settings()');
  const audit = run('audit()');
  pending[0]({semantic_mode:'block'});
  pending[1]([]);
  await Promise.all([settings, audit]);
  assert.deepEqual(toasts, []);
});

test('idle monitoring renews only on trusted foreground activity and returns to login on expiry', async () => {
  const timers = new Map();
  const requests = [];
  const messages = [];
  let id = 0, now = 0;
  const document = {visibilityState:'visible', addEventListener() {}};
  const context = vm.createContext({
    document, Date:{now:() => now}, currentAccount:{role:'admin'}, idleTimer:null, activityTimer:null, nextActivityAt:0,
    setTimeout(fn, wait) { timers.set(++id,{fn, at:now + wait}); return id; },
    clearTimeout(timer) { timers.delete(timer); },
    async api(path, options) {
      requests.push([path,options?.method || 'GET']);
      if (path === '/api/me') throw new Error('未登录');
      return {idle_remaining_ms:600000};
    },
    showLogin: message => messages.push(message),
  });
  vm.runInContext(source.slice(source.indexOf('function watchConsoleExpiry('), source.indexOf('function toast(')), context);
  const run = code => vm.runInContext(code,context);
  const advance = async to => {
    now = to;
    for (const [timer, entry] of timers) {
      if (entry.at <= now) { timers.delete(timer); await entry.fn(); }
    }
  };
  run('watchConsoleExpiry({idle_remaining_ms:600000})');
  run('recordConsoleActivity({isTrusted:false})');
  document.visibilityState = 'hidden';
  run('recordConsoleActivity({isTrusted:true})');
  await advance(1000);
  assert.deepEqual(requests,[]);
  document.visibilityState = 'visible';
  run('recordConsoleActivity({isTrusted:true})');
  await advance(1000);
  assert.deepEqual(requests,[['/api/session/activity','POST']]);
  await advance(600000);
  assert.equal(messages.length,0);
  await advance(601000);
  assert.deepEqual(requests,[['/api/session/activity','POST'],['/api/me','GET']]);
  assert.deepEqual(messages,['会话已结束，请重新登录。']);
});
test('changing the grouping range refreshes the snapshot and keeps applied filters', async () => {
  const {run, pending, urls, nodes} = consolePages();
  run('logGrouped = true; logs()');
  assert.match(urls[0], /hours=24/);
  nodes.get('#q-domain').value = 'applied.example';
  run('searchAttackLogs()');
  pending[1]({groups: [], total_groups: 0, total_events: 0, size: 20, snapshot: 'old', hours: 24});
  await new Promise(setImmediate);
  nodes.get('#q-domain').value = 'draft.example';
  run('changeAttackLogHours(168)');
  assert.match(urls[2], /domain=applied\.example/);
  assert.match(urls[2], /hours=168/);
  assert.doesNotMatch(urls[2], /snapshot=/);
  pending[2]({groups: [], total_groups: 0, total_events: 0, size: 20, snapshot: 'fresh', hours: 168});
  await new Promise(setImmediate);
  assert.match(nodes.get('#log-group-summary').innerHTML, /最近 7 天/);
  pending[0]({groups: [], total_groups: 0, total_events: 0, size: 20, snapshot: 'stale', hours: 24});
});
