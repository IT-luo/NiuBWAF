const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = readFileSync(path.join(__dirname, '../internal/web/app.js'), 'utf8');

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
  const urls = [];
  const toasts = [];
  const charts = [];
  const main = {
    addEventListener() {},
    set innerHTML(html) {
      for (const node of nodes.values()) node.isConnected = false;
      nodes.clear();
      for (const [, id] of html.matchAll(/id="([^"]+)"/g)) {
        nodes.set('#' + id, { isConnected: true, value: '', innerHTML: '', querySelectorAll: () => [],
          addEventListener(type, listener) { this[type] = listener; } });
      }
    },
  };
  const context = vm.createContext({
    $: id => id === '#main' ? main : nodes.get(id) || null,
    currentAccount: {role: 'admin'}, pageHead: (_, __, actions) => actions || '', ico: () => '',
    confirm: () => true, URLSearchParams,
    toast: message => toasts.push(message), esc: String, emptyHTML: (_, message) => message,
    api: url => new Promise(resolve => { urls.push(url); pending.push(resolve); }),
    spanSeg: id => `<div id="${id}"></div>`, rankPanel: (_, id) => `<div id="${id}"></div>`,
    rankList: () => '', card: (_, amount) => String(amount), fmtN: String,
    tipStyle: {}, axisStyle: {}, areaGrad: () => ({}), DONUT_COLORS: [],
    secretField: () => '',
    window: {addEventListener() {}},
    donutOpt: () => ({}), barOpt: () => ({}), setInterval: () => 1, dashTimer: null,
    mkChart() { const chart = {setOption() {}}; charts.push(chart); return chart; },
    setChartOption(chart, options, notMerge) { chart.setOption(options, notMerge); },
  });
  vm.runInContext(source.slice(source.indexOf('let logPage ='), source.indexOf('function openRequestDiagnostic(')), context);
  vm.runInContext(source.slice(source.indexOf('async function clearAttackLogs()'), source.indexOf('/* ---------------- 规则调优')), context);
  vm.runInContext(readFileSync(path.join(__dirname, '../internal/web/incident-operations.js'), 'utf8'), context);
  vm.runInContext(source.slice(source.indexOf('async function audit()'), source.indexOf("window.addEventListener('resize'")), context);
  vm.runInContext(source.slice(source.indexOf('async function traffic()'), source.indexOf('async function sites()')), context);
  vm.runInContext(source.slice(source.indexOf('async function settings()'), source.indexOf('async function saveBotPolicy()')), context);
  return { run: code => vm.runInContext(code, context), pending, urls, toasts, nodes, charts };
}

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
  nodes.get('#q-domain').value = 'draft.example';
  run('logPage++;loadLogs()');
  run('searchAttackLogs()');
  assert.match(urls[2], /page=2.*domain=applied\.example/);
  assert.match(urls[3], /page=1.*domain=draft\.example/);
  for (const resolve of pending) resolve({list: [], total: 0, size: 20});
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
