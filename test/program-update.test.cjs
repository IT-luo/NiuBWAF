const assert = require('node:assert/strict');
const test = require('node:test');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

test('program updater explains missing prerequisites and submits the exact verified version', async () => {
  const source = fs.readFileSync(path.join(__dirname, '../internal/web/app.js'), 'utf8');
  const elements = Object.fromEntries(['[data-update-check]', '[data-update-install]', '[data-update-current]', '[data-update-last-result]', '[data-upgrade-retirement]', '[data-upgrade-refresh]', 'select', '[role=status]'].map(selector => [selector, {}]));
  elements.select.value = 'gitee';
  const panel = {isConnected: true, querySelector: selector => elements[selector]};
  const requests = [];
  const saved = new Map();
  let finishJob;
  let reloads = 0;
  const waits = [];
  let confirmation;
  let checkError = false;
  let available = {version: 'v1.6.0', can_apply: true};
  let capabilities = {current: 'v1.5.0', can_check: false, can_install: false, reason: '服务器尚未配置有效的发版验签公钥。'};
  const context = vm.createContext({
    currentAccount: {},
    confirm: message => { confirmation = message; return true; },
    location: {reload: () => reloads++},
    setTimeout: callback => waits.push(callback),
    URLSearchParams,
    sessionStorage: {
      getItem: key => saved.get(key),
      setItem: (key, value) => saved.set(key, value),
      removeItem: key => saved.delete(key),
    },
    api: async (url, options) => {
      if (url.includes('?')) {
        assert.equal(url, '/api/program-update?source=github&version=v1.6.0');
        return new Promise(resolve => { finishJob = resolve; });
      }
      assert.equal(url, '/api/program-update');
      if (!options) return capabilities;
      requests.push(JSON.parse(JSON.stringify(options.body)));
      if (checkError) throw checkError;
      return options.body.version ? {queued: true} : available;
    },
    panel,
  });
  vm.runInContext(source.slice(source.indexOf('async function initProgramUpdate('), source.indexOf('async function operations()')), context);
  const init = () => vm.runInContext('initProgramUpdate(panel)', context);
  await init();
  assert.equal(elements['[data-update-check]'].disabled, true);
  assert.equal(elements['[data-update-install]'].disabled, true);
  assert.match(elements['[role=status]'].textContent, /验签公钥/);

  capabilities = {current: 'v1.5.0', can_check: true, can_install: true, restart_required: true};
  await init();
  assert.deepEqual(requests[0], {source: 'gitee'});
  assert.match(elements['[data-upgrade-retirement]'].textContent, /Windows.*短暂停服/);
  assert.equal(elements['[data-update-install]'].textContent, '升级至 v1.6.0');
  elements.select.value = 'github';
  elements.select.onchange();
  assert.equal(elements['[data-update-install]'].disabled, true);
  elements['[data-update-check]'].onclick();
  await new Promise(setImmediate);
  elements['[data-update-install]'].onclick();
  await new Promise(setImmediate);
  assert.match(confirmation, /Windows 服务会短暂停止/);
  assert.deepEqual(requests[2], {source: 'github', version: 'v1.6.0'});
  assert.match(elements['[role=status]'].textContent, /任务已提交/);
  assert.equal(saved.size, 1);
  assert.equal(elements['[data-update-install]'].disabled, true);
  finishJob({state: 'succeeded', current: 'v1.5.0'});
  await new Promise(setImmediate);
  assert.match(elements['[role=status]'].textContent, /尚未确认.*v1.5.0/);
  assert.equal(elements['[data-update-last-result]'].hidden, true);
  assert.equal(elements['[data-update-install]'].disabled, true);
  assert.equal(saved.size, 1);
  assert.equal(reloads, 0);
  waits.shift()();
  await new Promise(setImmediate);
  finishJob({state: 'succeeded', current: 'v1.6.0'});
  await new Promise(setImmediate);
  assert.equal(elements['[data-update-current]'].textContent, 'v1.6.0');
  assert.match(elements['[role=status]'].textContent, /Windows 服务已重新启动/);
  assert.equal(saved.size, 0);
  assert.equal(reloads, 1);
  capabilities = {current: 'v1.6.0', can_check: true, can_install: true,
    last_result: {version: 'v1.6.0', state: 'succeeded'}};
  elements.select.value = 'gitee';
  checkError = new Error('发行信息未通过验证，升级已阻止。');
  await init();
  assert.match(elements['[data-update-last-result]'].textContent, /v1.6.0.*通过健康检查/);
  assert.match(elements['[role=status]'].textContent, /^Gitee：发行信息未通过验证/);
  assert.equal(elements['[data-update-install]'].disabled, true);
  checkError = new TypeError('Failed to fetch');
  await init();
  assert.match(elements['[role=status]'].textContent, /无法连接管理台/);
  capabilities = {current: 'v1.5.1', can_check: true, can_install: false, restart_required: true,
    reason: '请用 service install 注册 NiuB WAF 原生服务。'};
  checkError = new Error('所选来源暂无可验证的 Windows x64 网页更新。');
  await init();
  assert.match(elements['[data-upgrade-retirement]'].textContent, /service install/);
  assert.match(elements['[role=status]'].textContent, /暂无可验证的 Windows x64 网页更新/);
  assert.equal(elements['[data-update-install]'].disabled, true);
  checkError = false;
  capabilities = {current: 'v1.5.1', can_check: true, can_install: false,
    reason: '服务器尚未启用管理台升级权限。'};
  available = {};
  await init();
  assert.equal(elements['[role=status]'].textContent, '当前已是最新版本。');
  assert.equal(elements['[data-update-install]'].disabled, true);

  available = {version: 'v1.6.0', can_apply: true};
  elements['[data-update-check]'].onclick();
  await new Promise(setImmediate);
  assert.match(elements['[role=status]'].textContent, /可用新版 v1.6.0.*尚未启用管理台升级权限/);
  assert.equal(elements['[data-update-install]'].disabled, true);

  capabilities = {current: 'v1.5.1', can_check: true, can_install: false, hot_upgrade: {
    state: 'available', retiring_count: 2, retiring_limit: 2,
    retiring: [{pid: 100, elapsed_seconds: 15, open_connections: 0}, {pid: 101, elapsed_seconds: 5}],
  }};
  await elements['[data-upgrade-refresh]'].onclick();
  const retirement = elements['[data-upgrade-retirement]'];
  assert.match(retirement.textContent, /2 \/ 2.*达到上限.*PID 100.*15 秒.*0 条连接.*PID 101.*连接数不可用/);
  assert.equal(elements['[data-update-install]'].disabled, true);
  capabilities = {...capabilities, can_install: true, hot_upgrade: {state: 'available', retiring_count: 0, retiring_limit: 2}};
  await elements['[data-upgrade-refresh]'].onclick();
  assert.match(retirement.textContent, /0 \/ 2/);
  assert.equal(elements['[data-update-install]'].disabled, false);
});

test('updater resumes a delayed submission, including after storage loss and a failed initial read', async () => {
  const source = fs.readFileSync(path.join(__dirname, '../internal/web/app.js'), 'utf8');
  const code = source.slice(source.indexOf('async function initProgramUpdate('), source.indexOf('async function operations()'));
  const makePanel = () => {
    const elements = {select: {value:'gitee'}};
    return {isConnected: true, querySelector: selector => elements[selector] ??= {}};
  };
  const current = 'v1.5.0', version = 'v1.6.0';
  const status = {current, can_check:true, can_install:true, observation_seconds:23 * 60};
  let submit, polls = 0, checks = 0, fail = false, now = 0;
  const timers = [];
  const ctx = vm.createContext({
    currentAccount: {}, confirm: () => true, URLSearchParams,
    Date: {now: () => now},
    setTimeout: callback => timers.push(callback),
    api: async (url, options) => {
      if (url.includes('?')) {
        assert.equal(url, '/api/program-update?source=github&version=' + version);
        polls++;
        return {current, state:now >= 18 * 60 * 1000 ? 'rolled_back' : 'running'};
      }
      if (fail) throw new Error('offline');
      if (!options) return {...status};
      if (options.body.version) return new Promise(resolve => { submit = resolve; });
      checks++;
      return {version, can_apply:true};
    },
  });
  vm.runInContext(code, ctx);
  const first = makePanel();
  first.querySelector('select').value = 'github';
  await ctx.initProgramUpdate(first);
  first.querySelector('[data-update-install]').onclick();
  first.isConnected = false;
  const second = makePanel();
  const reentry = ctx.initProgramUpdate(second);
  await new Promise(setImmediate);
  status.pending = {source:'github', version, state:'running'};
  submit({queued:true});
  await reentry;
  await new Promise(setImmediate);
  assert.equal(checks, 1);
  assert.equal(polls, 1);
  assert.equal(second.querySelector('[data-update-install]').disabled, true);
  now = 18 * 60 * 1000;
  timers.shift()();
  await new Promise(setImmediate);
  assert.equal(polls, 2);
  assert.match(second.querySelector('[role=status]').textContent, /回滚/);
  second.isConnected = false;
  const third = makePanel();
  fail = true;
  await ctx.initProgramUpdate(third);
  fail = false;
  await third.querySelector('[data-upgrade-refresh]').onclick();
  await new Promise(setImmediate);
  assert.equal(third.querySelector('[data-update-current]').textContent, current);
  assert.equal(third.querySelector('select').value, 'github');
  assert.equal(polls, 3);
  delete status.pending;
  status.last_result = {state:'failed', version};
  await third.querySelector('[data-upgrade-refresh]').onclick();
  assert.match(third.querySelector('[data-update-last-result]').textContent, /未能完成升级/);
});
