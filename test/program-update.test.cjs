const assert = require('node:assert/strict');
const test = require('node:test');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

test('program updater explains missing prerequisites and submits the exact verified version', async () => {
  const source = fs.readFileSync(path.join(__dirname, '../internal/web/app.js'), 'utf8');
  const elements = Object.fromEntries(['[data-update-check]', '[data-update-install]', '[data-update-current]', '[data-update-last-result]', 'select', '[role=status]'].map(selector => [selector, {}]));
  elements.select.value = 'gitee';
  const panel = {isConnected: true, querySelector: selector => elements[selector]};
  const requests = [];
  const saved = new Map();
  let finishJob;
  let reloads = 0;
  let checkError = false;
  let available = {version: 'v1.6.0', can_apply: true};
  let capabilities = {current: 'v1.5.0', can_check: false, can_install: false, reason: '服务器尚未配置有效的发版验签公钥。'};
  const context = vm.createContext({
    currentAccount: {},
    confirm: () => true,
    location: {reload: () => reloads++},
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
      if (checkError) throw new Error("无法验证正式发行版");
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

  capabilities = {current: 'v1.5.0', can_check: true, can_install: true};
  await init();
  assert.deepEqual(requests[0], {source: 'gitee'});
  assert.equal(elements['[data-update-install]'].textContent, '升级至 v1.6.0');
  elements.select.value = 'github';
  elements.select.onchange();
  assert.equal(elements['[data-update-install]'].disabled, true);
  elements['[data-update-check]'].onclick();
  await new Promise(setImmediate);
  elements['[data-update-install]'].onclick();
  await new Promise(setImmediate);
  assert.deepEqual(requests[2], {source: 'github', version: 'v1.6.0'});
  assert.match(elements['[role=status]'].textContent, /任务已提交/);
  assert.equal(saved.size, 1);
  assert.equal(elements['[data-update-install]'].disabled, true);
  finishJob({state: 'succeeded', current: 'v1.6.0'});
  await new Promise(setImmediate);
  assert.equal(elements['[data-update-current]'].textContent, 'v1.6.0');
  assert.match(elements['[role=status]'].textContent, /通过健康检查/);
  assert.equal(saved.size, 0);
  assert.equal(reloads, 1);
  capabilities = {current: 'v1.6.0', can_check: true, can_install: true,
    last_result: {version: 'v1.6.0', state: 'succeeded'}};
  checkError = true;
  await init();
  assert.match(elements['[data-update-last-result]'].textContent, /v1.6.0.*通过健康检查/);
  assert.match(elements['[role=status]'].textContent, /无法验证正式发行版/);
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

});
