const assert = require('node:assert/strict');
const test = require('node:test');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

test('explicit update source survives reload and takes precedence over background discovery', async () => {
  const code = fs.readFileSync(path.join(__dirname, '../internal/web/app.js'), 'utf8');
  const prefs = new Map();
  const checks = [];
  async function mount() {
    const nodes = new Map([['select', {value: 'gitee'}]]);
    const panel = {isConnected: true, querySelector(key) {
      if (!nodes.has(key)) nodes.set(key, {});
      return nodes.get(key);
    }};
    const ctx = vm.createContext({
      panel, currentAccount: {}, programUpdateNoticeSource: 'gitee',
      localStorage: {getItem: k => prefs.get(k), setItem: (k, v) => prefs.set(k, v)},
      api: async (_, opts) => {
        if (!opts) return {can_check: true, current: 'v1.5.6'};
        checks.push(opts.body.source);
        return {};
      },
    });
    await vm.runInContext(code.slice(code.indexOf('async function initProgramUpdate('),
      code.indexOf('async function operations()')) + '\ninitProgramUpdate(panel)', ctx);
    return nodes.get('select');
  }
  const first = await mount();
  first.value = 'github';
  first.onchange();
  const second = await mount();
  assert.equal(second.value, 'github');
  second.value = 'gitee';
  second.onchange();
  assert.equal((await mount()).value, 'gitee');
  assert.deepEqual(checks, ['gitee', 'github', 'gitee']);
});
function updatePanel(status, poll) {
  const code = fs.readFileSync(path.join(__dirname, '../internal/web/app.js'), 'utf8');
  const nodes = new Map([['select', {value: 'gitee'}]]);
  const panel = {isConnected: true, querySelector(key) {
    if (!nodes.has(key)) nodes.set(key, {});
    return nodes.get(key);
  }};
  const ctx = vm.createContext({
    panel, currentAccount: {}, URLSearchParams, AbortSignal,
    api: async (url, opts) => {
      if (url.includes('?')) return poll(opts);
      if (opts?.method === 'POST') return {version: 'v1.5.6', can_apply: true};
      return {...status};
    },
  });
  vm.runInContext(code.slice(code.indexOf('async function initProgramUpdate('),
    code.indexOf('async function operations()')), ctx);
  return {nodes, init: () => ctx.initProgramUpdate(panel)};
}

test('refresh discards old install offer when another process changes the running version', async () => {
  const status = {current: 'v1.5.5', can_check: true, can_install: true};
  const {nodes, init} = updatePanel(status);
  await init();
  const install = nodes.get('[data-update-install]');
  assert.equal(install.disabled, false);
  status.current = 'v1.5.7';
  await nodes.get('[data-upgrade-refresh]').onclick();
  assert.equal(install.disabled, true);
  assert.doesNotMatch(install.textContent, /1\.5\.6/);
});

test('upgrade status requests use a timeout signal during a service restart', async () => {
  let signal;
  const {init} = updatePanel({current: 'v1.5.5', pending: {source: 'github', version: 'v1.5.6'}}, opts => {
    signal = opts?.signal;
    return {state: 'rolled_back', current: 'v1.5.5'};
  });
  await init();
  assert.ok(signal instanceof AbortSignal);
});
