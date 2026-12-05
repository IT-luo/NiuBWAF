const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const app = readFileSync(path.join(__dirname, '../internal/web/app.js'), 'utf8');

function startLookup() {
  const input = {value: '2001:db8::1', focus() {}};
  const site = {value: '', disabled: true};
  const button = {disabled: true};
  const form = {elements: {ip: input, site}, addEventListener(type, listener) { this[type] = listener; }};
  const result = {isConnected: true, innerHTML: '', textContent: ''};
  const nodes = {
    '#modal-root': {},
    '#ip-policy-form': form,
    '#ip-policy-result': result,
    '#ip-policy-submit': button,
  };
  const calls = [];
  const context = vm.createContext({
    $: selector => nodes[selector], URLSearchParams, closeModal() {},
    api(url) { return new Promise((resolve, reject) => calls.push({url, resolve, reject})); },
  });
  vm.runInContext(app.split(/\r?\n/).find(line => line.startsWith('const esc =')), context);
  vm.runInContext(readFileSync(path.join(__dirname, '../internal/web/ip-policy.js'), 'utf8'), context);
  const pending = vm.runInContext("openIPPolicyLookup('2001:db8::1', 'safe.example')", context);
  return {pending, calls, input, site, button, form, result};
}

test('lookup scopes an escaped result to the selected site', async () => {
  const {pending, calls, site, result} = startLookup();
  assert.equal(calls[0].url, '/api/sites');
  calls[0].resolve([{id: 7, domain: 'safe.example', enabled: true}, {id: 8, domain: '<bad>', enabled: false}]);
  await new Promise(setImmediate);
  assert.equal(site.value, '7');
  assert.match(site.innerHTML, /&lt;bad&gt;/);
  assert.equal(calls[1].url, '/api/ip-policy?site_id=7&ip=2001%3Adb8%3A%3A1');
  calls[1].resolve({
    ip: '2001:db8::1', site: {id: 7, domain: '<img src=x>'}, decision: 'request_rules',
    allowlist: false, blacklist: false, reputation: {enabled: true, active: false}, geo: {mode: 'off'},
  });
  await pending;
  assert.match(result.innerHTML, /继续执行请求规则/);
  assert.match(result.innerHTML, /&lt;img src=x&gt;/);
  assert.doesNotMatch(result.innerHTML, /<img/);
});

test('a response for the previous lookup does not replace the current result', async () => {
  const {pending, calls, input, form, result} = startLookup();
  calls[0].resolve([{id: 7, domain: 'safe.example', enabled: true}]);
  await new Promise(setImmediate);
  input.value = '192.0.2.5';
  const next = form.submit({preventDefault() {}});
  calls[2].reject(new Error('current result'));
  await next;
  calls[1].reject(new Error('previous result'));
  await pending;
  assert.equal(result.textContent, 'current result');
});
